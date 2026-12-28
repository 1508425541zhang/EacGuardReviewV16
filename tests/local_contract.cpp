// Offline ABI tests. The real SDK is compiled into this translation unit,
// with all device I/O and heap operations replaced before inclusion.
#define NOMINMAX
#include <windows.h>
#include <winioctl.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <memory>
#include <type_traits>
#include <initializer_list>
#include <cstring>
#include <cstdlib>
#include "../sdk/local/eac_guard_local_sdk.h"

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "local contract failure line %d: %s\n", __LINE__, #x); std::exit(1); } } while (0)

enum class Fault {
    None, Io, Short, Excess, Size, Version, Magic, BadStatus, TooMany,
    BadText, Origin, WrongTarget, EmptyMiddle, Overrun, Grow, Shrink
};
struct Scenario {
    unsigned total = 0;
    Fault fault = Fault::None;
    unsigned faultOnCall = 1;
    unsigned failAllocation = 0;
    unsigned calls = 0;
    unsigned attempts = 0;
    unsigned cursor = 0;
};
static Scenario scenario;
static unsigned allocations, frees;
static int fakeDevice;
static EG_LOCAL_CTX ctx{&fakeDevice};

static void reset(unsigned total = 0, Fault fault = Fault::None, unsigned onCall = 1, unsigned failAt = 0) {
    CHECK(allocations == frees);
    scenario = Scenario{total, fault, onCall, failAt};
}

static void *testCalloc(size_t count, size_t bytes) {
    CHECK(count && bytes);
    if (++scenario.attempts == scenario.failAllocation) return nullptr;
    void *p = std::calloc(count, bytes);
    CHECK(p != nullptr);
    ++allocations;
    return p;
}
static void testFree(void *p) {
    CHECK(p && frees < allocations);
    ++frees;
    std::free(p);
}

template<class T>
static T& header(void *output, DWORD bytes, Fault f) {
    CHECK(bytes == sizeof(T) && output);
    auto& out = *static_cast<T *>(output);
    out.Size = f == Fault::Size ? 0u : bytes;
    out.Version = f == Fault::Version ? 0u : EAC_GUARD_VERSION;
    return out;
}
static unsigned magic(Fault f) { return f == Fault::Magic ? 0u : EAC_RESPONSE_MAGIC; }
template<size_t N>
static void unterminated(wchar_t (&s)[N]) { std::fill_n(s, N, L'q'); }

template<class T>
static const T& request(void *input, DWORD bytes) {
    CHECK(input && bytes == sizeof(T));
    const auto& in = *static_cast<const T *>(input);
    CHECK(in.Size == bytes && in.Magic == EAC_IOCTL_MAGIC && in.Version == EAC_GUARD_VERSION);
    return in;
}
static void populate(EAC_PROCESS_INFO& row, unsigned i, Fault f) {
    row.Pid = 100 + i; row.Name[0] = L'x';
    if (f == Fault::BadText) unterminated(row.Name);
}
static void populate(EAC_MODULE_INFO& row, unsigned i, Fault f) {
    row.Size = 200 + i; row.Name[0] = L'y';
    if (f == Fault::BadText) unterminated(row.Path);
}
static void populate(EAC_THREAD_INFO& row, unsigned i, Fault) { row.Tid = 300 + i; }

template<class Input, class Output>
static void reply(void *input, DWORD inBytes, void *output, DWORD outBytes, Fault f) {
    const auto& in = request<Input>(input, inBytes);
    auto& out = header<Output>(output, outBytes, f);
    constexpr bool paged = std::is_same_v<Input, EAC_PROCESS_LIST_INPUT> ||
                           std::is_same_v<Input, EAC_MODULE_LIST_INPUT>;
    CHECK(in.MaxCount == _countof(out.Entries));
    out.Magic = magic(f);
    out.Status = f == Fault::BadStatus ? 0xc0000001u : 0u;
    unsigned start = 0, total = scenario.total;
    if constexpr (paged) {
        CHECK(in.StartIndex == scenario.cursor);
        start = in.StartIndex;
        if (f == Fault::Grow) total = in.MaxCount * 2;
        if (f == Fault::Shrink) total = 1;
        out.TotalCount = total;
        out.StartIndex = f == Fault::Origin ? start + 1 : start;
    } else {
        CHECK(in.Pid == 55);
        out.Pid = f == Fault::WrongTarget ? 33u : in.Pid;
    }
    const unsigned remaining = start < total ? total - start : 0;
    out.Count = (std::min)(remaining, in.MaxCount);
    if (f == Fault::TooMany) { out.Count = ~0u; return; }
    if (f == Fault::EmptyMiddle) out.Count = 0;
    if (f == Fault::Overrun) out.Count = in.MaxCount;
    for (unsigned j = 0; j < out.Count; ++j) populate(out.Entries[j], start + j, f);
    scenario.cursor += out.Count;
}

static BOOL WINAPI MockDeviceIoControl(HANDLE device, DWORD code, LPVOID input, DWORD inBytes,
                                      LPVOID output, DWORD outBytes, LPDWORD bytes, LPOVERLAPPED async) {
    CHECK(device == ctx.Device && bytes && !async && output && ++scenario.calls <= 65);
    const Fault f = scenario.calls == scenario.faultOnCall ? scenario.fault : Fault::None;
    *bytes = outBytes;
    if (f == Fault::Short) --*bytes;
    if (f == Fault::Excess) ++*bytes;
    if (f == Fault::Io) { std::memset(output, 0xab, outBytes); return FALSE; }
    switch (code) {
    case IOCTL_EAC_PROTECT: {
        CHECK(input && inBytes==sizeof(EAC_PROTECT_INPUT));
        const auto& in=*static_cast<const EAC_PROTECT_INPUT*>(input);
        CHECK(in.Size==sizeof(in) && in.Magic==EAC_IOCTL_MAGIC);
        auto& out=header<EAC_PROTECT_OUTPUT>(output,outBytes,f);
        out.Magic=magic(f);
        out.ProtectedPid=f==Fault::WrongTarget ? 1234u : in.Pid;
        break;
    }
    case IOCTL_EAC_PING:
        header<EAC_PING_OUTPUT>(output, outBytes, f).Reserved = magic(f);
        break;
    case IOCTL_EAC_STATUS: {
        auto& s = header<EAC_STATUS_OUTPUT>(output, outBytes, f);
        s.Magic = magic(f);
        if (f == Fault::BadText) unterminated(s.LastReason);
        break;
    }
    case IOCTL_EAC_DMA_STATUS: {
        auto& d = header<EAC_DMA_OUTPUT>(output, outBytes, f);
        d.Magic = magic(f); d.Status = f == Fault::BadStatus ? 0xc0000001u : 0u;
        break;
    }
    case IOCTL_EAC_CAPTURE_STATUS: {
        auto& c = header<EAC_CAPTURE_OUTPUT>(output, outBytes, f);
        c.Magic = magic(f); c.Status = f == Fault::BadStatus ? 0xc0000001u : 0u;
        c.RunningCount = EAC_CAPTURE_MAX_RUNNING;
        c.EventCount = f == Fault::TooMany ? ~0u : EAC_CAPTURE_MAX_EVENTS;
        if (f == Fault::BadText) unterminated(c.Running[EAC_CAPTURE_MAX_RUNNING - 1].Name);
        break;
    }
    case IOCTL_EAC_HWID: {
        auto& h = header<EAC_HWID_OUTPUT>(output, outBytes, f);
        h.Reserved = magic(f); h.MacCount = f == Fault::TooMany ? ~0u : EAC_MAX_TRACKED_MACS;
        if (f == Fault::BadText) unterminated(h.MacAddresses[EAC_MAX_TRACKED_MACS - 1]);
        break;
    }
    case IOCTL_EAC_SCAN: {
        CHECK(input && inBytes == sizeof(EAC_SCAN_INPUT));
        const auto& in = *static_cast<const EAC_SCAN_INPUT *>(input);
        CHECK(in.Size == inBytes && in.Magic == EAC_IOCTL_MAGIC && in.TargetPid == 55 && in.Flags == 3);
        auto& s = header<EAC_SCAN_OUTPUT>(output, outBytes, f);
        s.Reserved = magic(f); s.Flags = in.Flags;
        s.TargetPid = f == Fault::WrongTarget ? 88u : in.TargetPid;
        s.FindingCount = f == Fault::TooMany ? ~0u : EAC_MAX_FINDINGS;
        if (f == Fault::BadText) unterminated(s.Findings[EAC_MAX_FINDINGS - 1].Detail);
        break;
    }
    case IOCTL_EAC_PROCESS_LIST:
        reply<EAC_PROCESS_LIST_INPUT,EAC_PROCESS_LIST_OUTPUT>(input,inBytes,output,outBytes,f);
        break;
    case IOCTL_EAC_MODULE_LIST:
        reply<EAC_MODULE_LIST_INPUT,EAC_MODULE_LIST_OUTPUT>(input,inBytes,output,outBytes,f);
        break;
    case IOCTL_EAC_PROCESS_MODULES:
        reply<EAC_PROCESS_MODULES_INPUT,EAC_PROCESS_MODULES_OUTPUT>(input,inBytes,output,outBytes,f);
        break;
    case IOCTL_EAC_PROCESS_THREADS:
        reply<EAC_THREAD_LIST_INPUT,EAC_THREAD_LIST_OUTPUT>(input,inBytes,output,outBytes,f);
        break;
    default:
        CHECK(false);
    }
    return TRUE;
}

#define DeviceIoControl MockDeviceIoControl
#define calloc testCalloc
#define free testFree
#include "../sdk/local/eac_guard_local_sdk.cpp"
#undef free
#undef calloc
#undef DeviceIoControl

static constexpr Fault invalidHeaders[] = {
    Fault::Io, Fault::Short, Fault::Excess, Fault::Size, Fault::Version, Fault::Magic
};
template<class T>
static void checkFixed(BOOL (*api)(EG_LOCAL_CTX *, T *), std::initializer_list<Fault> more) {
    T out{};
    reset();
    CHECK(api(&ctx, &out) && out.Size == sizeof(T) && scenario.calls == 1);
    auto reject = [&](Fault f) {
        reset(0, f);
        CHECK(!api(&ctx, &out));
        const auto *bytes = reinterpret_cast<const unsigned char *>(&out);
        CHECK(std::all_of(bytes, bytes + sizeof(T), [](unsigned char b) { return !b; }));
    };
    for (Fault f : invalidHeaders) reject(f);
    for (Fault f : more) reject(f);
}

static void fixed() {
    checkFixed(EgLocalPing, {});
    checkFixed(EgLocalStatus, {Fault::BadText});
    checkFixed(EgLocalDmaStatus, {Fault::BadStatus});
    checkFixed(EgLocalCaptureStatus, {Fault::BadStatus,Fault::BadText,Fault::TooMany});
    checkFixed(EgLocalHwid, {Fault::TooMany,Fault::BadText});
    EAC_SCAN_OUTPUT *scan = nullptr;
    auto failScan = [&](Fault f, unsigned failAt) {
        reset(0, f, 1, failAt);
        CHECK(!EgLocalScan(&ctx, 55, 3, &scan) && !scan);
        CHECK(allocations == frees);
    };
    for (Fault f : invalidHeaders) failScan(f, 0);
    for (Fault f : {Fault::TooMany, Fault::BadText, Fault::WrongTarget}) failScan(f, 0);
    failScan(Fault::None, 1);
    reset();
    CHECK(EgLocalScan(&ctx, 55, 3, &scan) && scan && scan->FindingCount == EAC_MAX_FINDINGS);
    EgLocalFree(scan);
    std::puts("PASS local fixed queries: response bytes, header, status, array counts, names and scan target");
}

static bool validOrdinal(const EAC_PROCESS_INFO& p, unsigned i) { return p.Pid == 100 + i; }
static bool validOrdinal(const EAC_MODULE_INFO& m, unsigned i) { return m.Size == 200 + i; }
static bool validOrdinal(const EAC_THREAD_INFO& t, unsigned i) { return t.Tid == 300 + i; }

template<class Row, class Call>
static void checkRows(Call get, unsigned pageSize, unsigned limit, bool paged, bool strings) {
    Row unused{};
    Row *data = &unused;
    unsigned count = ~0u;
    auto reject = [&](unsigned total, Fault f, unsigned onCall = 1, unsigned failAt = 0) {
        reset(total, f, onCall, failAt);
        data = &unused;
        count = ~0u;
        CHECK(!get(&data, &count) && !data && !count);
        CHECK(allocations == frees);
        if (failAt) CHECK(scenario.attempts == failAt);
    };
    auto accept = [&](unsigned total, unsigned expected, Fault f = Fault::None) {
        reset(total, f, 2);
        data = &unused;
        count = ~0u;
        CHECK(get(&data, &count) && count == expected && (data != nullptr) == (expected != 0));
        for (unsigned i = 0; i < count; ++i) CHECK(validOrdinal(data[i],i));
        if (f == Fault::None) CHECK(scenario.attempts == (total ? 2u : 1u));
        EgLocalFree(data);
        CHECK(allocations == frees);
    };
    CHECK(!get(nullptr, &count) && !count);
    CHECK(!get(&data, nullptr) && !data);
    accept(0, 0);
    accept(1, 1);
    accept(pageSize, pageSize);
    for (Fault f : invalidHeaders) reject(1, f);
    for (Fault f : {Fault::TooMany, Fault::BadStatus}) reject(1, f);
    if (strings) reject(1, Fault::BadText);
    reject(1, Fault::None, 1, 1);
    reject(1, Fault::None, 1, 2);
    if (paged) {
        accept(limit, limit);
        CHECK(scenario.calls == limit / pageSize);
        accept(pageSize + 1, pageSize + 1);
        accept(pageSize + 1, pageSize * 2, Fault::Grow);
        accept(pageSize + 1, pageSize, Fault::Shrink);
        reject(limit + 1, Fault::None);
        for (Fault f : {Fault::Io, Fault::Short, Fault::TooMany, Fault::EmptyMiddle,
                        Fault::Origin, Fault::Overrun, Fault::BadText, Fault::BadStatus})
            reject(pageSize + 1, f, 2);
        reject(pageSize + 1, Fault::Grow, 2, 3);
    } else {
        reject(1, Fault::WrongTarget);
    }
}

int main() {
    CHECK(!EgLocalEnforce(&ctx, 0, 0));
    CHECK(GetLastError()==ERROR_NOT_SUPPORTED);
    reset();
    CHECK(EgLocalProtect(&ctx,3000,0) && EgLocalProtect(&ctx,0,0));
    for (auto fault:{Fault::Short,Fault::Excess,Fault::Size,Fault::Version,Fault::Magic,Fault::WrongTarget}) {
        reset(0,fault);
        CHECK(!EgLocalProtect(&ctx,3000,0) && GetLastError()==ERROR_INVALID_DATA);
    }
    std::puts("PASS SDK protection request and release, rejected six invalid replies");
    fixed();
    checkRows<EAC_PROCESS_INFO>([](EAC_PROCESS_INFO **out, unsigned *n) {
        return EgLocalGetProcesses(&ctx, out, n);
    }, EAC_MAX_PROCESS_ENTRIES, 1024, true, true);
    checkRows<EAC_MODULE_INFO>([](EAC_MODULE_INFO **out, unsigned *n) {
        return EgLocalGetKernelModules(&ctx, out, n);
    }, EAC_MAX_KERNEL_MODULE_ENTRIES, 2048, true, true);
    checkRows<EAC_MODULE_INFO>([](EAC_MODULE_INFO **out, unsigned *n) {
        return EgLocalGetProcessModules(&ctx, 55, out, n);
    }, EAC_MAX_PROCESS_MODULE_ENTRIES, EAC_MAX_PROCESS_MODULE_ENTRIES, false, true);
    checkRows<EAC_THREAD_INFO>([](EAC_THREAD_INFO **out, unsigned *n) {
        return EgLocalGetProcessThreads(&ctx, 55, out, n);
    }, EAC_MAX_THREAD_ENTRIES, EAC_MAX_THREAD_ENTRIES, false, false);
    CHECK(allocations == frees);
    std::printf("PASS local SDK: 10 read APIs, empty/failed/partial pages, growth/shrink, allocation failures, allocations=%u frees=%u\n",
                allocations, frees);
    return 0;
}
