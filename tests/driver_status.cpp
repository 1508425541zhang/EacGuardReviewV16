// The production header is compiled against these local fakes. No access to
// the service manager or a driver is possible in this executable.
#include <windows.h>
#include <winsvc.h>
#include <cstdio>
#include <cstdlib>
#include <cwchar>

namespace {
void require(bool ok,int line) {
    if (!ok) {
        std::fprintf(stderr,"FAIL V14 driver status test at line %d\n",line);
        std::exit(1);
    }
}
#define VERIFY(condition) require((condition),__LINE__)

struct Fixture {
    DWORD managerError{}, openError{}, queryError{};
    DWORD type=SERVICE_KERNEL_DRIVER, state=SERVICE_RUNNING, exitCode{};
    DWORD last{};
    unsigned managers{}, services{}, queries{}, closes{};
    bool managerOpen{}, serviceOpen{};
} fake;

int managerTag,serviceTag;
const auto managerHandle=reinterpret_cast<SC_HANDLE>(&managerTag);
const auto serviceHandle=reinterpret_cast<SC_HANDLE>(&serviceTag);
SC_HANDLE fakeManager(LPCWSTR machine,LPCWSTR database,DWORD access) {
    VERIFY(!machine && !database && access==SC_MANAGER_CONNECT);
    VERIFY(!fake.managerOpen && !fake.serviceOpen);
    ++fake.managers;
    fake.last=fake.managerError;
    if (fake.last) return nullptr;
    fake.managerOpen=true;
    return managerHandle;
}
SC_HANDLE fakeOpen(SC_HANDLE manager,LPCWSTR name,DWORD access) {
    VERIFY(fake.managerOpen && !fake.serviceOpen && manager==managerHandle);
    VERIFY(std::wcscmp(name,L"EacGuard")==0 && access==SERVICE_QUERY_STATUS);
    ++fake.services;
    fake.last=fake.openError;
    if (fake.last) return nullptr;
    fake.serviceOpen=true;
    return serviceHandle;
}
BOOL fakeQuery(SC_HANDLE service,SERVICE_STATUS* status) {
    VERIFY(fake.managerOpen && fake.serviceOpen && service==serviceHandle && status);
    ++fake.queries;
    fake.last=fake.queryError;
    if (fake.last) return FALSE;
    status->dwServiceType=fake.type;
    status->dwCurrentState=fake.state;
    status->dwWin32ExitCode=fake.exitCode;
    return TRUE;
}
BOOL fakeClose(SC_HANDLE handle) {
    if (handle==serviceHandle) {
        VERIFY(fake.managerOpen && fake.serviceOpen);
        fake.serviceOpen=false;
    } else {
        VERIFY(handle==managerHandle && fake.managerOpen && !fake.serviceOpen);
        fake.managerOpen=false;
    }
    ++fake.closes;
    fake.last=ERROR_INVALID_HANDLE;
    return TRUE;
}
DWORD fakeLast() { return fake.last; }
}

#define OpenSCManagerW fakeManager
#define OpenServiceW fakeOpen
#define QueryServiceStatus fakeQuery
#define CloseServiceHandle fakeClose
#define GetLastError fakeLast
#include "../game/driver_status.hpp"
#undef GetLastError
#undef CloseServiceHandle
#undef QueryServiceStatus
#undef OpenServiceW
#undef OpenSCManagerW

namespace {
using namespace eg14::driver;
unsigned checks=0;
void expect(Status result,Status expected) {
    VERIFY(result==expected);
    VERIFY(text(result) && *text(result));
    ++checks;
}
void service(Status expected) {
    const unsigned connected=fake.managerError ? 0 : 1;
    const unsigned acquired=connected && !fake.openError ? 1 : 0;
    expect(onOpenFailure(ERROR_FILE_NOT_FOUND),expected);
    VERIFY(!fake.managerOpen && !fake.serviceOpen);
    VERIFY(fake.managers==1 && fake.services==connected && fake.queries==acquired);
    VERIFY(fake.closes==connected+acquired);
    fake={};
}

void serviceTests() {
    expect(onOpenFailure(ERROR_SHARING_VIOLATION),Status::busy);
    expect(onOpenFailure(ERROR_BUSY),Status::busy);
    expect(onOpenFailure(ERROR_LOCK_VIOLATION),Status::busy);
    expect(onOpenFailure(ERROR_ACCESS_DENIED),Status::deviceDenied);
    expect(onOpenFailure(ERROR_PRIVILEGE_NOT_HELD),Status::deviceDenied);
    expect(onOpenFailure(ERROR_INVALID_IMAGE_HASH),Status::imageRejected);
    VERIFY(!fake.managers);
    fake.managerError=ERROR_ACCESS_DENIED;        service(Status::serviceDenied);
    fake.managerError=RPC_S_SERVER_UNAVAILABLE;  service(Status::serviceUnknown);
    fake.openError=ERROR_ACCESS_DENIED;           service(Status::serviceDenied);
    fake.openError=ERROR_SERVICE_DOES_NOT_EXIST;  service(Status::missingService);
    fake.openError=ERROR_SERVICE_MARKED_FOR_DELETE; service(Status::stopping);
    fake.queryError=ERROR_ACCESS_DENIED;          service(Status::serviceDenied);
    fake.queryError=ERROR_INVALID_HANDLE;         service(Status::serviceUnknown);
    fake.type=SERVICE_WIN32_OWN_PROCESS;          service(Status::wrongService);
    fake.state=SERVICE_STOPPED;                  service(Status::stopped);
    fake.state=SERVICE_STOPPED;
    fake.exitCode=ERROR_INVALID_IMAGE_HASH;      service(Status::imageRejected);
    fake.state=SERVICE_START_PENDING;            service(Status::starting);
    fake.state=SERVICE_STOP_PENDING;             service(Status::stopping);
    fake.state=SERVICE_PAUSED;                   service(Status::serviceUnknown);
    fake.type=SERVICE_FILE_SYSTEM_DRIVER;        service(Status::noDevice);
    service(Status::noDevice);
}

void deviceTests() {
    expect(onQueryFailure(ERROR_INVALID_DATA),Status::incompatible);
    expect(onQueryFailure(ERROR_INSUFFICIENT_BUFFER),Status::incompatible);
    expect(onQueryFailure(ERROR_REVISION_MISMATCH),Status::incompatible);
    expect(onQueryFailure(ERROR_DEVICE_NOT_CONNECTED),Status::noDevice);
    expect(onQueryFailure(ERROR_ACCESS_DENIED),Status::deviceDenied);
    expect(onQueryFailure(ERROR_BUSY),Status::busy);
    expect(onQueryFailure(ERROR_SUCCESS),Status::queryFailed);
    constexpr DWORD self=200;
    EAC_STATUS_OUTPUT state{};
    state.Size=sizeof(state);
    state.Magic=EAC_RESPONSE_MAGIC;
    state.Version=EAC_GUARD_VERSION;
    state.DriverState=2;
    state.ClientPid=self;
    state.OpenCount=1;
    state.Capabilities=EAC_CAP_SECUREBOOT;
    expect(assess(state,self),Status::ready);
    expect(assess(state,self,true),Status::protectionLost);
    expect(assess(state,0),Status::inactive);
    auto row=state; row.Version++; expect(assess(row,self),Status::incompatible);
    row=state; row.Size--; expect(assess(row,self),Status::incompatible);
    row=state; row.Magic=0; expect(assess(row,self),Status::incompatible);
    row=state; row.DriverState=3; expect(assess(row,self),Status::inactive);
    row=state; row.DriverState=4; expect(assess(row,self),Status::inactive);
    row=state; row.OpenCount=0; expect(assess(row,self),Status::inactive);
    row=state; row.OpenCount=2; expect(assess(row,self),Status::busy);
    row=state; row.ClientPid++; expect(assess(row,self),Status::busy);
    row=state; row.Capabilities=0; expect(assess(row,self),Status::secureBootUnknown);
    row=state; row.AuthFlags=EAC_AUTH_FLAG_AUTO_FOLLOW; expect(assess(row,self),Status::busy);
    row=state; row.AuthFlags=EAC_AUTH_FLAG_REVOKED; expect(assess(row,self),Status::revoked);
    row=state; row.ProtectedPid=self; expect(assess(row,self),Status::busy);
    expect(assess(row,self,true),Status::protectionLost);
    row.AuthFlags=EAC_AUTH_FLAG_PROTECTED;
    expect(assess(row,self),Status::busy);
    expect(assess(row,self,true),Status::ready);
    expect(assess(row,self,false,true),Status::busy);
    auto handoff=row;
    handoff.Capabilities|=EAC_CAP_TARGET_PID;
    expect(assess(handoff,self,false,true),Status::ready);
    expect(assess(handoff,self,true,true),Status::busy);
    handoff.AuthFlags|=EAC_AUTH_FLAG_AUTO_FOLLOW;
    expect(assess(handoff,self,false,true),Status::ready);
    handoff.OpenCount=2; expect(assess(handoff,self,false,true),Status::busy);
    handoff.OpenCount=1; handoff.ClientPid++; expect(assess(handoff,self,false,true),Status::busy);
    handoff.ClientPid=self; handoff.ProtectedPid++; expect(assess(handoff,self,false,true),Status::protectionLost);
    handoff.AuthFlags|=EAC_AUTH_FLAG_REVOKED; expect(assess(handoff,self,false,true),Status::revoked);
    row.ProtectedPid=self+1;
    expect(assess(row,self),Status::busy);
    expect(assess(row,self,true),Status::protectionLost);
    row.AuthFlags|=EAC_AUTH_FLAG_REVOKED;
    expect(assess(row,self,true),Status::revoked);
    VERIFY(!fake.managers);
}
}

int main() {
    serviceTests();
    deviceTests();
    std::printf("PASS V16 driver status: %u offline cases, read-only service rights, handle cleanup, ABI and launcher bindings\n",checks);
}
