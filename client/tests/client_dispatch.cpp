// Offline CLI contract. All driver requests and filter operations are simulated.
// The page reader still uses the production IOCP and shared-memory transports.
#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <windows.h>
#include <winioctl.h>
#include <fltUser.h>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include "../local_pages.hpp"
#include "../shared_pages.hpp"

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr,"CLI contract %d: %s\n",__LINE__,#x); std::exit(2); } } while (0)

namespace {
constexpr unsigned samplePid = 31416;
int portToken;
struct Fixture {
    DWORD code{};
    unsigned opens{}, closes{}, calls{}, filters{}, windows{}, pid{}, flags{}, next{};
} trace;

HANDLE TestOpen(LPCWSTR name, DWORD access, DWORD, LPSECURITY_ATTRIBUTES, DWORD creation, DWORD, HANDLE) {
    CHECK(!std::wcscmp(name, L"\\\\.\\EacGuard") && access == (GENERIC_READ | GENERIC_WRITE));
    CHECK(creation == OPEN_EXISTING && trace.opens == 0);
    ++trace.opens;
    return &trace;
}
BOOL TestClose(HANDLE h) {
    if (h == &portToken) {
        CHECK(trace.filters == 2);
        ++trace.filters;
        return TRUE;
    }
    CHECK(h == &trace && trace.closes == 0);
    ++trace.closes;
    return TRUE;
}
HRESULT TestConnect(LPCWSTR name, DWORD, LPCVOID, WORD, LPSECURITY_ATTRIBUTES, HANDLE* port) {
    CHECK(!std::wcscmp(name, EAC_FILTER_PORT_NAME) && port && trace.filters == 0);
    ++trace.filters;
    *port = &portToken;
    return S_OK;
}
HRESULT TestMessage(HANDLE port, LPVOID, DWORD, LPVOID data, DWORD n, LPDWORD used) {
    CHECK(port == &portToken && data && used && n == sizeof(EAC_FILTER_OUTPUT) && trace.filters == 1);
    ++trace.filters;
    auto& result = *static_cast<EAC_FILTER_OUTPUT*>(data);
    result.Magic = EAC_FILTER_OUTPUT_MAGIC;
    *used = n;
    return S_OK;
}
BOOL TestWindows(WNDENUMPROC, LPARAM) {
    ++trace.windows;
    return TRUE;
}
template<typename Input>
const Input& Request(LPVOID data, DWORD length) {
    CHECK(data && length == sizeof(Input));
    const auto& request = *static_cast<const Input*>(data);
    CHECK(request.Size == length && request.Magic == EAC_IOCTL_MAGIC);
    return request;
}
template<typename Output>
Output& Reply(LPVOID data, DWORD length) {
    CHECK(data && length == sizeof(Output));
    auto& reply = *static_cast<Output*>(data);
    reply.Size = sizeof(Output);
    reply.Version = EAC_GUARD_VERSION;
    reply.Magic = EAC_RESPONSE_MAGIC;
    return reply;
}
BOOL TestIo(HANDLE h, DWORD code, LPVOID in, DWORD n, LPVOID out, DWORD size, LPDWORD used, LPOVERLAPPED ov) {
    CHECK(h == &trace && !ov && out && used && trace.opens == 1 && trace.closes == 0);
    if (!trace.calls++) trace.code = code;
    std::memset(out, 0, size);
    *used = size;
    switch (code) {
    case IOCTL_EAC_PING: {
        CHECK(size == sizeof(EAC_PING_OUTPUT));
        auto& result = *static_cast<EAC_PING_OUTPUT*>(out);
        result.Size = size;
        result.Version = EAC_GUARD_VERSION;
        result.Reserved = EAC_RESPONSE_MAGIC;
        break;
    }
    case IOCTL_EAC_PROTECT: {
        const auto& input = Request<EAC_PROTECT_INPUT>(in, n);
        trace.flags = input.Flags;
        trace.pid = input.Pid;
        Reply<EAC_PROTECT_OUTPUT>(out, size).ProtectedPid = input.Pid;
        break;
    }
    case IOCTL_EAC_SCAN: {
        const auto& input = Request<EAC_SCAN_INPUT>(in, n);
        CHECK(size == sizeof(EAC_SCAN_OUTPUT));
        auto& result = *static_cast<EAC_SCAN_OUTPUT*>(out);
        result.Size = size;
        result.Version = EAC_GUARD_VERSION;
        result.Reserved = EAC_RESPONSE_MAGIC;
        result.TargetPid = trace.pid = input.TargetPid;
        result.Flags = trace.flags = input.Flags;
        break;
    }
    case IOCTL_EAC_PROCESS_LIST: {
        const auto& input = Request<EAC_PROCESS_LIST_INPUT>(in, n);
        CHECK(input.Version == EAC_GUARD_VERSION && input.StartIndex == trace.next && trace.next < 129);
        CHECK(input.MaxCount == EAC_MAX_PROCESS_ENTRIES);
        auto& page = Reply<EAC_PROCESS_LIST_OUTPUT>(out, size);
        page.TotalCount = 129;
        page.StartIndex = input.StartIndex;
        page.Count = (std::min)(129u - trace.next, input.MaxCount);
        for (unsigned i = 0; i < page.Count; ++i) {
            auto& row = page.Entries[i];
            row.Pid = 1000 + trace.next++;
            CHECK(swprintf_s(row.Name, L"test-%04u", row.Pid) > 0);
        }
        break;
    }
    case IOCTL_EAC_PROCESS_MODULES: {
        const auto& input = Request<EAC_PROCESS_MODULES_INPUT>(in, n);
        CHECK(input.Version == EAC_GUARD_VERSION && input.MaxCount == EAC_MAX_PROCESS_MODULE_ENTRIES);
        Reply<EAC_PROCESS_MODULES_OUTPUT>(out, size).Pid = trace.pid = input.Pid;
        break;
    }
    case IOCTL_EAC_PROCESS_THREADS: {
        const auto& input = Request<EAC_THREAD_LIST_INPUT>(in, n);
        CHECK(input.Version == EAC_GUARD_VERSION && input.MaxCount == EAC_MAX_THREAD_ENTRIES);
        Reply<EAC_THREAD_LIST_OUTPUT>(out, size).Pid = trace.pid = input.Pid;
        break;
    }
    case IOCTL_EAC_STATUS: Reply<EAC_STATUS_OUTPUT>(out, size); break;
    case IOCTL_EAC_MODULE_LIST: Reply<EAC_MODULE_LIST_OUTPUT>(out, size); break;
    case IOCTL_EAC_DMA_STATUS: Reply<EAC_DMA_OUTPUT>(out, size); break;
    case IOCTL_EAC_CAPTURE_STATUS: Reply<EAC_CAPTURE_OUTPUT>(out, size); break;
    case IOCTL_EAC_HWID:
        // Avoid starting the host's hardware, adapter, or TPM collectors.
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    default: CHECK(false);
    }
    return TRUE;
}
}

#define wmain ClientMain
#define CreateFileW TestOpen
#define CloseHandle TestClose
#define DeviceIoControl TestIo
#define FilterConnectCommunicationPort TestConnect
#define FilterSendMessage TestMessage
#define EnumWindows TestWindows
#include "../eac_guard_client.cpp"
#undef EnumWindows
#undef FilterSendMessage
#undef FilterConnectCommunicationPort
#undef DeviceIoControl
#undef CloseHandle
#undef CreateFileW
#undef wmain

static void Expect(std::vector<std::wstring> args, DWORD code, int rc = 0, unsigned calls = 1) {
    trace = {};
    wchar_t name[] = L"cli";
    std::vector<wchar_t*> argv{name};
    for (auto& word : args) argv.push_back(word.data());
    const int count = static_cast<int>(argv.size());
    argv.push_back(nullptr);
    CHECK(ClientMain(count, argv.data()) == rc);
    CHECK(trace.opens == trace.closes && trace.opens == (rc == ERROR_NOT_SUPPORTED ? 0u : 1u));
    CHECK(trace.code == code && trace.calls == calls);
}

int wmain(int argc, wchar_t** argv) {
    if (egpages::IsReader(argc, argv)) return ClientMain(argc, argv);
    if (argc >= 2 && !std::wcscmp(argv[1], L"procs")) {
        const int result = ClientMain(argc, argv);
        CHECK(!result && trace.opens == 1 && trace.closes == 1 && trace.calls == 3 && trace.next == 129);
        return 0;
    }
    for (auto token : {L"read", L"PHYS", L"Kill", L"enforce"})
        Expect({token}, 0, ERROR_NOT_SUPPORTED, 0);
    Expect({L"protect", L"31416", L"--require-tpm"}, IOCTL_EAC_PROTECT);
    CHECK(trace.pid == samplePid && trace.flags == EAC_PROTECT_FLAG_REQUIRE_TPM);
    Expect({L"protect", L"0"}, IOCTL_EAC_PROTECT);
    CHECK(!trace.pid && !trace.flags);
    Expect({L"scan", L"--pid", L"31416", L"--deep"}, IOCTL_EAC_SCAN);
    CHECK(trace.pid == samplePid && trace.flags == EAC_SCAN_FLAG_DEEP);
    Expect({L"scan", L"--all", L"--deep"}, IOCTL_EAC_SCAN);
    CHECK(!trace.pid && trace.flags == (EAC_SCAN_FLAG_SCAN_ALL | EAC_SCAN_FLAG_DEEP));
    Expect({L"pmodules", L"31416"}, IOCTL_EAC_PROCESS_MODULES);
    CHECK(trace.pid == samplePid);
    Expect({L"threads", L"31416"}, IOCTL_EAC_PROCESS_THREADS);
    CHECK(trace.pid == samplePid);
    Expect({L"modules"}, IOCTL_EAC_MODULE_LIST);
    Expect({L"ping"}, IOCTL_EAC_PING);
    Expect({L"status"}, IOCTL_EAC_STATUS, 0, 2);
    Expect({L"dma"}, IOCTL_EAC_DMA_STATUS);
    Expect({L"screen"}, IOCTL_EAC_CAPTURE_STATUS);
    CHECK(trace.windows == 1);
    Expect({L"hwid"}, IOCTL_EAC_HWID, 1);
    Expect({L"filter"}, 0, 0, 0);
    CHECK(trace.filters == 3);
    std::wprintf(L"PASS CLI offline dispatch, PID, flags, errors and handle pairing\n");
    return 0;
}
