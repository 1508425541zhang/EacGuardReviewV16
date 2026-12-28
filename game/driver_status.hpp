// Local diagnostics only. The caller owns its device handle. This code never
// opens the device, installs/starts a service, or changes a protection target.
#pragma once
#include <windows.h>
#include <winsvc.h>
#include "eac_guard_ioctl.h"
#pragma comment(lib, "advapi32.lib")

namespace eg14::driver {
enum class Status : unsigned {
    disabled, ready, missingService, stopped, starting, stopping, wrongService,
    serviceDenied, serviceUnknown, imageRejected, noDevice, busy, deviceDenied,
    incompatible, queryFailed, inactive, revoked, secureBootUnknown, protectionDenied,
    protectionLost
};

inline const wchar_t* text(Status result) noexcept {
    switch (result) {
    case Status::disabled:         return L"驱动未启用";
    case Status::ready:            return L"驱动就绪";
    case Status::missingService:   return L"未注册驱动服务";
    case Status::stopped:          return L"驱动服务未运行";
    case Status::starting:         return L"驱动正在启动";
    case Status::stopping:         return L"驱动正在停止";
    case Status::wrongService:     return L"服务类型不匹配";
    case Status::serviceDenied:    return L"无权查询驱动服务";
    case Status::serviceUnknown:   return L"服务状态未知";
    case Status::imageRejected:    return L"驱动映像校验失败";
    case Status::noDevice:         return L"驱动设备不可用";
    case Status::busy:             return L"驱动已占用";
    case Status::deviceDenied:     return L"驱动访问受限或占用";
    case Status::incompatible:     return L"驱动接口或响应异常";
    case Status::queryFailed:      return L"驱动查询失败";
    case Status::inactive:         return L"驱动未就绪";
    case Status::revoked:          return L"驱动授权已撤销";
    case Status::secureBootUnknown:return L"未确认安全启动";
    case Status::protectionDenied: return L"保护请求被拒绝";
    case Status::protectionLost:   return L"未确认本局保护";
    }
    return L"驱动状态未知";
}

namespace detail {
class ServiceHandle final {
public:
    const SC_HANDLE value;
    explicit ServiceHandle(SC_HANDLE handle) noexcept : value(handle) {}
    ~ServiceHandle() { if (value) CloseServiceHandle(value); }
    ServiceHandle(const ServiceHandle&) = delete;
    ServiceHandle& operator=(const ServiceHandle&) = delete;
};

inline Status serviceError(DWORD code) noexcept {
    switch (code) {
    case ERROR_ACCESS_DENIED:
    case ERROR_PRIVILEGE_NOT_HELD: return Status::serviceDenied;
    case ERROR_SERVICE_DOES_NOT_EXIST: return Status::missingService;
    case ERROR_SERVICE_MARKED_FOR_DELETE: return Status::stopping;
    default: return Status::serviceUnknown;
    }
}

inline Status inspectService() noexcept {
    ServiceHandle manager{OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT)};
    if (!manager.value) return serviceError(GetLastError());
    ServiceHandle driver{OpenServiceW(manager.value,L"EacGuard",SERVICE_QUERY_STATUS)};
    if (!driver.value) return serviceError(GetLastError());
    SERVICE_STATUS state{};
    if (!QueryServiceStatus(driver.value,&state)) return serviceError(GetLastError());
    if (state.dwServiceType!=SERVICE_KERNEL_DRIVER && state.dwServiceType!=SERVICE_FILE_SYSTEM_DRIVER)
        return Status::wrongService;
    switch (state.dwCurrentState) {
    case SERVICE_STOPPED:
        return state.dwWin32ExitCode==ERROR_INVALID_IMAGE_HASH ? Status::imageRejected : Status::stopped;
    case SERVICE_START_PENDING: return Status::starting;
    case SERVICE_STOP_PENDING: return Status::stopping;
    // The device open already failed. A running service alone cannot establish readiness.
    case SERVICE_RUNNING: return Status::noDevice;
    default: return Status::serviceUnknown;
    }
}
} // namespace detail

// Called only after a failed, consented EgLocalOpen. Do not try another open.
// Three independent driver paths can produce ERROR_ACCESS_DENIED (ACL, another
// controller, or closed admission). Report ambiguity instead of guessing.
inline Status onOpenFailure(DWORD code) noexcept {
    switch (code) {
    case ERROR_BUSY:
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION: return Status::busy;
    case ERROR_ACCESS_DENIED:
    case ERROR_PRIVILEGE_NOT_HELD: return Status::deviceDenied;
    case ERROR_INVALID_IMAGE_HASH: return Status::imageRejected;
    default: return detail::inspectService();
    }
}

inline Status onQueryFailure(DWORD code) noexcept {
    switch (code) {
    // EgLocalStatus returns ERROR_INVALID_DATA on version, size, magic or
    // string validation failure and has already wiped the rejected response.
    case ERROR_INVALID_DATA:
    case ERROR_REVISION_MISMATCH:
    case ERROR_INSUFFICIENT_BUFFER:
    case ERROR_BAD_LENGTH: return Status::incompatible;
    case ERROR_INVALID_HANDLE:
    case ERROR_DEVICE_NOT_CONNECTED:
    case ERROR_NOT_READY: return Status::noDevice;
    case ERROR_ACCESS_DENIED:
    case ERROR_PRIVILEGE_NOT_HELD: return Status::deviceDenied;
    case ERROR_BUSY:
    case ERROR_SHARING_VIOLATION: return Status::busy;
    default: return Status::queryFailed;
    }
}

// Ownership permits cleanup. A V16 launcher binding can instead be observed
// after its controller closes. Never clear or reassign a borrowed binding.
inline Status assess(const EAC_STATUS_OUTPUT& state,DWORD self,bool owned=false,bool borrowed=false) noexcept {
    if (state.Size!=sizeof(state) || state.Version!=EAC_GUARD_VERSION ||
        state.Magic!=EAC_RESPONSE_MAGIC) return Status::incompatible;
    constexpr unsigned running=2; // EgStateRunning in src/EacGuard.cpp, distinct from SERVICE_RUNNING
    if (state.DriverState!=running || !state.OpenCount || !self) return Status::inactive;
    if (state.AuthFlags & EAC_AUTH_FLAG_REVOKED) return Status::revoked;
    if (state.ClientPid!=self || state.OpenCount!=1 ||
        (!borrowed && (state.AuthFlags & EAC_AUTH_FLAG_AUTO_FOLLOW)))
        return Status::busy;
    if (borrowed && (owned || !(state.Capabilities & EAC_CAP_TARGET_PID))) return Status::busy;
    const bool protectedTarget=(state.AuthFlags & EAC_AUTH_FLAG_PROTECTED)!=0;
    if (owned || borrowed) {
        if (state.ProtectedPid!=self || !protectedTarget) return Status::protectionLost;
    } else if (state.ProtectedPid || protectedTarget) return Status::busy;
    if (!(state.Capabilities & EAC_CAP_SECUREBOOT)) return Status::secureBootUnknown;
    return Status::ready;
}
} // namespace eg14::driver
