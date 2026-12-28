// Offline diagnostics contract. Only synthetic platform and memory callbacks
// are visible to the implementation. No collection, upload, or valid sealing.
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <climits>
#include <initializer_list>

#define CHECK_DIAG(x) do { if (!(x)) { \
    std::fprintf(stderr, "diagnostics line %d: %s\n", __LINE__, #x); std::exit(1); \
} } while (0)

namespace fixture {
constexpr DWORDLONG GiB = 1ULL << 30;
struct Machine {
    WORD arch = PROCESSOR_ARCHITECTURE_AMD64;
    DWORD cpus = 12;
    DWORDLONG total = 25 * GiB;
    DWORDLONG available = 11 * GiB;
    DWORD load = 57;
    BOOL memoryOk = TRUE;
};
static Machine machine;
static unsigned systemCalls, memoryCalls;

static VOID WINAPI FakeNativeInfo(LPSYSTEM_INFO info) {
    CHECK_DIAG(info);
    ++systemCalls;
    *info = SYSTEM_INFO{};
    info->wProcessorArchitecture = machine.arch;
    info->dwNumberOfProcessors = machine.cpus;
}
static BOOL WINAPI FakeMemoryStatus(LPMEMORYSTATUSEX info) {
    CHECK_DIAG(info && info->dwLength == sizeof(*info));
    ++memoryCalls;
    *info = MEMORYSTATUSEX{};
    info->dwLength = sizeof(*info);
    info->ullTotalPhys = machine.total;
    info->ullAvailPhys = machine.available;
    info->dwMemoryLoad = machine.load;
    return machine.memoryOk;
}
}
#define GetNativeSystemInfo fixture::FakeNativeInfo
#define GlobalMemoryStatusEx fixture::FakeMemoryStatus
#include "../sdk/cloud/eac_guard_cloud_sdk.cpp"
#undef GlobalMemoryStatusEx
#undef GetNativeSystemInfo
#define EG_FIXTURES_ONLY
#include "cloud_json_smoke.cpp"
#undef EG_FIXTURES_ONLY

namespace fixture {
using Diag = EG_CLOUD_DIAGNOSTICS;
static_assert(sizeof(Diag) == 14 * sizeof(unsigned));
constexpr unsigned platform = EG_DIAG_PLATFORM;
constexpr unsigned memory = EG_DIAG_MEMORY;
constexpr unsigned runtime = platform | memory;
static unsigned passed, rejected, invalidEnvelopes;

struct Guarded {
    unsigned first;
    Diag value;
    unsigned last;
};
static void sample(unsigned groups, const Diag& expected, bool valid, bool badRequest = false) {
    Guarded out{};
    std::memset(&out, 0xa5, sizeof(out));
    systemCalls = memoryCalls = 0;
    const int rc = EgCloudReadRuntimeDiagnostics(groups, &out.value);
    CHECK_DIAG(out.first == 0xa5a5a5a5u && out.last == 0xa5a5a5a5u);
    CHECK_DIAG(std::memcmp(&out.value, &expected, sizeof(expected)) == 0);
    if (valid) {
        CHECK_DIAG(rc == EG_CLOUD_OK);
        CHECK_DIAG(memoryCalls == 1 && systemCalls == ((groups & platform) ? 1u : 0u));
        ++passed;
    } else {
        CHECK_DIAG(rc == (badRequest ? EG_CLOUD_ERR_PARAM : EG_CLOUD_ERR_LOCAL_METRICS));
        if (badRequest) {
            CHECK_DIAG(!systemCalls && !memoryCalls);
        }
        ++rejected;
    }
}

static Diag header(unsigned groups) {
    Diag d{};
    d.Size = sizeof(d);
    d.Groups = groups;
    return d;
}
static void checkPlatform(unsigned cpu, unsigned ram, unsigned arch = EG_DIAG_ARCH_X64) {
    auto d = header(platform);
    d.Architecture = arch;
    d.CpuBucket = cpu;
    d.RamGiBBucket = ram;
    sample(platform, d, true);
}
static void checkMemory(unsigned load, unsigned available) {
    auto d = header(memory);
    d.LoadPercent = load;
    d.AvailableGiBBucket = available;
    sample(memory, d, true);
}
static void groupsAndBounds() {
    machine = Machine{};
    auto d = header(runtime);
    d.Architecture = EG_DIAG_ARCH_X64;
    d.CpuBucket = 8;
    d.RamGiBBucket = 16;
    d.LoadPercent = 50;
    d.AvailableGiBBucket = 8;
    sample(runtime, d, true);
    checkPlatform(8, 16);
    checkMemory(50, 8);

    machine.arch = PROCESSOR_ARCHITECTURE_INTEL;
    checkPlatform(8, 16, EG_DIAG_ARCH_X86);
    machine.arch = PROCESSOR_ARCHITECTURE_ARM;
    checkPlatform(8, 16, EG_DIAG_ARCH_ARM);
    machine.arch = PROCESSOR_ARCHITECTURE_ARM64;
    checkPlatform(8, 16, EG_DIAG_ARCH_ARM64);
    machine.arch = PROCESSOR_ARCHITECTURE_UNKNOWN;
    checkPlatform(8, 16, EG_DIAG_ARCH_OTHER);
    machine = Machine{};
    machine.total = GiB - 1;
    machine.available = 0;
    checkPlatform(8, 1);
    machine = Machine{};

    // Each interval includes both its exact power of two and its last value.
    for (DWORD bucket = 1; bucket <= 256; bucket *= 2) {
        machine.cpus = bucket;
        checkPlatform(bucket, 16);
        machine.cpus = 2 * bucket - 1;
        checkPlatform(bucket, 16);
    }
    machine.cpus = MAXDWORD;
    checkPlatform(256, 16);
    machine = Machine{};
    machine.load = 29;
    for (unsigned bucket = 1; bucket <= 1024; bucket *= 2) {
        const DWORDLONG low = bucket * GiB;
        for (DWORDLONG bytes : {low, 2 * low - 1}) {
            machine.total = machine.available = bytes;
            checkPlatform(8, bucket);
            checkMemory(20, bucket);
        }
    }
    machine.total = machine.available = 4096 * GiB;
    checkPlatform(8, 1024);
    checkMemory(20, 1024);
    machine = Machine{};
    machine.cpus = 0;
    // MEMORY must not query or depend on the CPU count.
    machine.available = 0;
    checkMemory(50, 0);
    machine.available = GiB - 1;
    checkMemory(50, 0);
    machine.available = GiB;
    for (DWORD load = 0; load <= 100; ++load) {
        machine.load = load;
        checkMemory(load - load % 10, 1);
    }
}
static void failures() {
    machine = Machine{};
    systemCalls = memoryCalls = 0;
    CHECK_DIAG(EgCloudReadRuntimeDiagnostics(runtime, nullptr) == EG_CLOUD_ERR_PARAM);
    CHECK_DIAG(!systemCalls && !memoryCalls);
    for (unsigned groups = 0; groups < 32; ++groups) {
        if (groups == platform || groups == memory || groups == runtime) continue;
        sample(groups, Diag{}, false, true);
    }
    sample(UINT_MAX, Diag{}, false, true);
    machine.memoryOk = FALSE;
    for (unsigned groups : {platform, memory, runtime}) sample(groups, Diag{}, false);
    machine = Machine{};
    machine.cpus = 0;
    sample(platform, Diag{}, false);
    sample(runtime, Diag{}, false);
    machine = Machine{};
    machine.total = machine.available = 0;
    sample(platform, Diag{}, false);
    sample(runtime, Diag{}, false);
    machine = Machine{};
    machine.available = machine.total + 1;
    sample(memory, Diag{}, false);
    sample(runtime, Diag{}, false);
    machine = Machine{};
    machine.load = 101;
    sample(memory, Diag{}, false);
    sample(runtime, Diag{}, false);
    machine = Machine{};
    checkPlatform(8, 16);
}

static void invalid(const Diag& input) {
    const Diag unchanged = input;
    unsigned marker = 42;
    void *envelope = &marker;
    unsigned length = UINT_MAX;
    CHECK_DIAG(EgCloudSealDiagnostics(&input, &envelope, &length) == EG_CLOUD_ERR_PARAM);
    CHECK_DIAG(!envelope && !length && marker == 42);
    CHECK_DIAG(std::memcmp(&unchanged, &input, sizeof(input)) == 0);
    ++invalidEnvelopes;
}
static void badValues(Diag input, unsigned Diag::*field, std::initializer_list<unsigned> values) {
    for (unsigned value : values) {
        input.*field = value;
        invalid(input);
    }
}
static void invalidSealing() {
    systemCalls = memoryCalls = 0;
    unsigned marker = 42;
    void *out = &marker;
    unsigned len = 32;
    CHECK_DIAG(EgCloudSealDiagnostics(nullptr, &out, &len) == EG_CLOUD_ERR_PARAM && !out && !len);
    out = &marker;
    len = 32;
    auto empty = header(0);
    CHECK_DIAG(EgCloudSealDiagnostics(&empty, &out, nullptr) == EG_CLOUD_ERR_PARAM && !out);
    CHECK_DIAG(EgCloudSealDiagnostics(&empty, nullptr, &len) == EG_CLOUD_ERR_PARAM && !len);
    invalidEnvelopes += 3;
    invalid(header(0));
    invalid(header(16));
    invalid(header(EG_DIAG_PERFORMANCE | 0x80000000u));
    invalid(header(UINT_MAX));
    auto p = header(platform);
    p.Architecture = EG_DIAG_ARCH_X64;
    p.CpuBucket = 16;
    p.RamGiBBucket = 32;
    badValues(p, &Diag::Size, {0u, p.Size - 1, p.Size + 1, UINT_MAX});
    badValues(p, &Diag::Architecture, {EG_DIAG_ARCH_ARM64 + 1, UINT_MAX});
    badValues(p, &Diag::CpuBucket, {0u, 3u, 255u, 257u, 512u, UINT_MAX});
    badValues(p, &Diag::RamGiBBucket, {0u, 3u, 1023u, 1025u, 2048u, UINT_MAX});
    auto m = header(memory);
    m.LoadPercent = 50;
    m.AvailableGiBBucket = 8;
    badValues(m, &Diag::LoadPercent, {1u, 99u, 101u, 110u, UINT_MAX});
    badValues(m, &Diag::AvailableGiBBucket, {3u, 1023u, 1025u, 2048u, UINT_MAX});
    auto timing = header(EG_DIAG_PERFORMANCE);
    timing.CollectionMs = timing.UploadMs = 3600000;
    timing.QueueDepth = 1000000;
    badValues(timing, &Diag::CollectionMs, {3600001u, UINT_MAX});
    badValues(timing, &Diag::UploadMs, {3600001u, UINT_MAX});
    badValues(timing, &Diag::QueueDepth, {1000001u, UINT_MAX});
    auto counters = header(EG_DIAG_RELIABILITY);
    counters.Successful = counters.Failed = counters.Retries = 1000000;
    counters.LastErrorCode = 65535;
    badValues(counters, &Diag::Successful, {1000001u, UINT_MAX});
    badValues(counters, &Diag::Failed, {1000001u, UINT_MAX});
    badValues(counters, &Diag::Retries, {1000001u, UINT_MAX});
    badValues(counters, &Diag::LastErrorCode, {65536u, UINT_MAX});
    CHECK_DIAG(!systemCalls && !memoryCalls);
}
}

int main() {
    fixture::groupsAndBounds();
    fixture::failures();
    fixture::invalidSealing();
    CHECK_DIAG(!targetCalls && !allocations && !releases);
    std::printf("PASS diagnostics: %u synthetic samples, %u zeroed errors, %u invalid sealing requests rejected without output\n",
                fixture::passed, fixture::rejected, fixture::invalidEnvelopes);
    return 0;
}
