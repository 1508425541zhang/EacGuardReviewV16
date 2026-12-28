#include "eac_guard_local_sdk.h"
#include <stdlib.h>
#include <string.h>
#include <cwchar>
#include <memory>

static BOOL EgLocalSend(EG_LOCAL_CTX *Ctx, DWORD Code, const void *In, DWORD InLen,
                        void *Out, DWORD OutLen, DWORD *Bytes = NULL) {
    DWORD ret = 0;
    if (!Ctx || Ctx->Device == INVALID_HANDLE_VALUE || Ctx->Device == NULL) return FALSE;
    return DeviceIoControl(Ctx->Device, Code, (LPVOID)In, InLen, Out, OutLen,
                           Bytes ? Bytes : &ret, NULL) != 0;
}

BOOL EgLocalOpen(EG_LOCAL_CTX *Ctx, const wchar_t *DevicePath) {
    if (!Ctx) return FALSE;
    Ctx->Device = INVALID_HANDLE_VALUE;
    Ctx->Device = CreateFileW(DevicePath ? DevicePath : EG_LOCAL_DEVICE_PATH,
                              GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    return Ctx->Device != INVALID_HANDLE_VALUE;
}

VOID EgLocalClose(EG_LOCAL_CTX *Ctx) {
    if (Ctx && Ctx->Device != INVALID_HANDLE_VALUE) {
        CloseHandle(Ctx->Device);
        Ctx->Device = INVALID_HANDLE_VALUE;
    }
}

namespace {
// The v1 public ABI describes each page. These are the corresponding whole
// list limits from src/eg_shared.h, which is a kernel-only header.
constexpr unsigned MaxProcesses = 1024;
constexpr unsigned MaxKernelModules = 2048;

struct FreeBlock {
    void operator()(void *p) const noexcept { free(p); }
};
template<class T> using Block = std::unique_ptr<T, FreeBlock>;

template<class T>
Block<T> NewBlock(unsigned count = 1) {
    T *p = static_cast<T *>(calloc(count, sizeof(T)));
    if (!p) SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return Block<T>(p);
}

BOOL InvalidReply() {
    SetLastError(ERROR_INVALID_DATA);
    return FALSE;
}

template<size_t N>
bool Terminated(const wchar_t (&s)[N]) {
    return std::wmemchr(s, L'\0', N) != nullptr;
}

bool ValidDetails(const EAC_PING_OUTPUT& p) {
    return p.Reserved == EAC_RESPONSE_MAGIC;
}

bool ValidDetails(const EAC_STATUS_OUTPUT& s) {
    return s.Magic == EAC_RESPONSE_MAGIC && Terminated(s.LastReason);
}

bool ValidDetails(const EAC_DMA_OUTPUT& d) {
    return d.Magic == EAC_RESPONSE_MAGIC && d.Status == 0;
}

bool ValidDetails(const EAC_CAPTURE_OUTPUT& c) {
    if (c.Magic != EAC_RESPONSE_MAGIC || c.Status != 0 ||
        c.RunningCount > EAC_CAPTURE_MAX_RUNNING || c.EventCount > EAC_CAPTURE_MAX_EVENTS)
        return false;
    for (unsigned i = 0; i < c.RunningCount; ++i)
        if (!Terminated(c.Running[i].Name)) return false;
    for (unsigned i = 0; i < c.EventCount; ++i)
        if (!Terminated(c.Events[i].Name)) return false;
    return true;
}

bool ValidDetails(const EAC_HWID_OUTPUT& h) {
    if (h.Reserved != EAC_RESPONSE_MAGIC || h.MacCount > EAC_MAX_TRACKED_MACS ||
        !Terminated(h.MachineGuid) || !Terminated(h.ComputerName) ||
        !Terminated(h.CpuVendor) || !Terminated(h.CpuBrand) ||
        !Terminated(h.BiosVendor) || !Terminated(h.BiosVersion) ||
        !Terminated(h.BiosDate) || !Terminated(h.SystemManufacturer) ||
        !Terminated(h.SystemProduct) || !Terminated(h.BoardManufacturer) ||
        !Terminated(h.BoardProduct) || !Terminated(h.SmbiosUuid) ||
        !Terminated(h.DiskSerial)) return false;
    for (unsigned i = 0; i < h.MacCount; ++i)
        if (!Terminated(h.MacAddresses[i])) return false;
    return true;
}

bool ValidDetails(const EAC_SCAN_OUTPUT& s) {
    if (s.Reserved != EAC_RESPONSE_MAGIC || s.FindingCount > EAC_MAX_FINDINGS) return false;
    for (unsigned i = 0; i < s.FindingCount; ++i) {
        if (!Terminated(s.Findings[i].Name) || !Terminated(s.Findings[i].Detail)) return false;
    }
    return true;
}

bool ValidRow(const EAC_PROCESS_INFO& row) { return Terminated(row.Name); }
bool ValidRow(const EAC_MODULE_INFO& row) { return Terminated(row.Name) && Terminated(row.Path); }
bool ValidRow(const EAC_THREAD_INFO&) { return true; }

template<class Page>
bool ValidDetails(const Page& p) {
    if (p.Magic != EAC_RESPONSE_MAGIC || p.Status != 0 || p.Count > _countof(p.Entries))
        return false;
    for (unsigned i = 0; i < p.Count; ++i)
        if (!ValidRow(p.Entries[i])) return false;
    return true;
}

// Query responses are fixed-size structures. Reject short successful transfers
// before inspecting a single count or string, and never expose partial output.
template<class T>
BOOL ReadReply(EG_LOCAL_CTX *ctx, DWORD code, T *out,
               const void *input = nullptr, DWORD inputLength = 0) {
    if (!out) return FALSE;
    memset(out, 0, sizeof(T));
    DWORD bytes = 0;
    if (!EgLocalSend(ctx, code, input, inputLength, out, sizeof(T), &bytes)) {
        memset(out, 0, sizeof(T));
        return FALSE;
    }
    if (bytes != sizeof(T) || out->Size != sizeof(T) ||
        out->Version != EAC_GUARD_VERSION || !ValidDetails(*out)) {
        memset(out, 0, sizeof(T));
        return InvalidReply();
    }
    return TRUE;
}

template<class T>
bool ResetList(T **out, unsigned *count) {
    if (out) *out = nullptr;
    if (count) *count = 0;
    return out && count;
}

template<class Input, class Page, class Row>
BOOL ReadList(EG_LOCAL_CTX *ctx, DWORD code, unsigned limit, Row **out, unsigned *count) {
    if (!ResetList(out, count)) return FALSE;
    auto page = NewBlock<Page>();
    if (!page) return FALSE;
    Input in{};
    in.Size = sizeof(in);
    in.Magic = EAC_IOCTL_MAGIC;
    in.Version = EAC_GUARD_VERSION;
    in.MaxCount = static_cast<unsigned>(_countof(page->Entries));
    Block<Row> rows;
    unsigned capacity = 0;
    for (;;) {
        if (!ReadReply(ctx, code, page.get(), &in, sizeof(in))) return FALSE;
        const unsigned start = in.StartIndex, total = page->TotalCount, n = page->Count;
        if (page->StartIndex != start || total > limit) return InvalidReply();
        // The device takes a fresh snapshot on each page. A newer, shorter
        // snapshot may legitimately end at or before the current cursor.
        if (!n) {
            if (start < total) return InvalidReply();
            break;
        }
        if (start >= total || n > total - start) return InvalidReply();
        const unsigned next = start + n;
        if (next > capacity) {
            // Reserve once for a stable list. A later growth is bounded by
            // the same driver limit. Keep ownership private until completion.
            unsigned grow = capacity * 2;
            if (grow > limit) grow = limit;
            const unsigned wanted = total > grow ? total : grow;
            auto larger = NewBlock<Row>(wanted);
            if (!larger) return FALSE;
            if (start) memcpy(larger.get(), rows.get(), sizeof(Row) * start);
            rows.swap(larger);
            capacity = wanted;
        }
        memcpy(rows.get() + start, page->Entries, sizeof(Row) * n);
        in.StartIndex = next;
        if (next == total) break;
    }
    *count = in.StartIndex;
    *out = rows.release();
    return TRUE;
}

template<class Input, class Reply, class Row>
BOOL ReadTarget(EG_LOCAL_CTX *ctx, DWORD code, unsigned pid, Row **out, unsigned *count) {
    if (!ResetList(out, count)) return FALSE;
    auto reply = NewBlock<Reply>();
    if (!reply) return FALSE;
    Input in{};
    in.Size = sizeof(in);
    in.Magic = EAC_IOCTL_MAGIC;
    in.Version = EAC_GUARD_VERSION;
    in.Pid = pid;
    in.MaxCount = static_cast<unsigned>(_countof(reply->Entries));
    if (!ReadReply(ctx, code, reply.get(), &in, sizeof(in))) return FALSE;
    if (reply->Pid != pid) return InvalidReply();
    if (reply->Count) {
        auto copy = NewBlock<Row>(reply->Count);
        if (!copy) return FALSE;
        memcpy(copy.get(), reply->Entries, sizeof(Row) * reply->Count);
        *out = copy.release();
        *count = reply->Count;
    }
    return TRUE;
}
} // namespace

BOOL EgLocalPing(EG_LOCAL_CTX *Ctx, EAC_PING_OUTPUT *Out) {
    return ReadReply(Ctx, IOCTL_EAC_PING, Out);
}

BOOL EgLocalStatus(EG_LOCAL_CTX *Ctx, EAC_STATUS_OUTPUT *Out) {
    return ReadReply(Ctx, IOCTL_EAC_STATUS, Out);
}

BOOL EgLocalDmaStatus(EG_LOCAL_CTX *Ctx, EAC_DMA_OUTPUT *Out) {
    return ReadReply(Ctx, IOCTL_EAC_DMA_STATUS, Out);
}

BOOL EgLocalCaptureStatus(EG_LOCAL_CTX *Ctx, EAC_CAPTURE_OUTPUT *Out) {
    return ReadReply(Ctx, IOCTL_EAC_CAPTURE_STATUS, Out);
}

BOOL EgLocalHwid(EG_LOCAL_CTX *Ctx, EAC_HWID_OUTPUT *Out) {
    return ReadReply(Ctx, IOCTL_EAC_HWID, Out);
}

BOOL EgLocalScan(EG_LOCAL_CTX *Ctx, unsigned int TargetPid, unsigned int Flags,
                 EAC_SCAN_OUTPUT **Out) {
    if (!Out) return FALSE;
    *Out = nullptr;
    auto result = NewBlock<EAC_SCAN_OUTPUT>();
    if (!result) return FALSE;
    EAC_SCAN_INPUT input{};
    input.Size = sizeof(input);
    input.TargetPid = TargetPid;
    input.Flags = Flags;
    input.Magic = EAC_IOCTL_MAGIC;
    if (!ReadReply(Ctx, IOCTL_EAC_SCAN, result.get(), &input, sizeof(input))) return FALSE;
    if (result->TargetPid != TargetPid || result->Flags != Flags) return InvalidReply();
    *Out = result.release();
    return TRUE;
}

BOOL EgLocalGetProcesses(EG_LOCAL_CTX *Ctx, EAC_PROCESS_INFO **Out, unsigned int *Count) {
    return ReadList<EAC_PROCESS_LIST_INPUT, EAC_PROCESS_LIST_OUTPUT>(
        Ctx, IOCTL_EAC_PROCESS_LIST, MaxProcesses, Out, Count);
}

BOOL EgLocalGetKernelModules(EG_LOCAL_CTX *Ctx, EAC_MODULE_INFO **Out, unsigned int *Count) {
    return ReadList<EAC_MODULE_LIST_INPUT, EAC_MODULE_LIST_OUTPUT>(
        Ctx, IOCTL_EAC_MODULE_LIST, MaxKernelModules, Out, Count);
}

BOOL EgLocalGetProcessModules(EG_LOCAL_CTX *Ctx, unsigned int Pid,
                              EAC_MODULE_INFO **Out, unsigned int *Count) {
    return ReadTarget<EAC_PROCESS_MODULES_INPUT, EAC_PROCESS_MODULES_OUTPUT>(
        Ctx, IOCTL_EAC_PROCESS_MODULES, Pid, Out, Count);
}

BOOL EgLocalGetProcessThreads(EG_LOCAL_CTX *Ctx, unsigned int Pid,
                              EAC_THREAD_INFO **Out, unsigned int *Count) {
    return ReadTarget<EAC_THREAD_LIST_INPUT, EAC_THREAD_LIST_OUTPUT>(
        Ctx, IOCTL_EAC_PROCESS_THREADS, Pid, Out, Count);
}

BOOL EgLocalProtect(EG_LOCAL_CTX *Ctx, unsigned int Pid, unsigned int Flags) {
    EAC_PROTECT_INPUT in;
    EAC_PROTECT_OUTPUT out;
    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.Size = sizeof(in);
    in.Pid = Pid;
    in.Magic = EAC_IOCTL_MAGIC;
    in.Flags = Flags;
    DWORD bytes = 0;
    if (!EgLocalSend(Ctx, IOCTL_EAC_PROTECT, &in, sizeof(in), &out, sizeof(out), &bytes)) return FALSE;
    if (bytes != sizeof(out) || out.Size != sizeof(out) || out.Version != EAC_GUARD_VERSION ||
        out.Magic != EAC_RESPONSE_MAGIC ||
        ((Pid || !(Flags & EAC_PROTECT_FLAG_AUTO_FOLLOW)) && out.ProtectedPid != Pid)) return InvalidReply();
    return TRUE;
}

BOOL EgLocalEnforce(EG_LOCAL_CTX *, unsigned int, unsigned int) {
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

VOID EgLocalFree(void *Ptr) {
    if (Ptr) free(Ptr);
}
