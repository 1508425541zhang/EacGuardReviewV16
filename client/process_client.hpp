#pragma once
#include "local_pages.hpp"
#include "shared_pages.hpp"
#include <cstdio>

namespace egpages {
inline DWORD Print(void *, const Page& p) noexcept {
    if (!p.StartIndex && std::wprintf(L"processes: total=%u\n", p.TotalCount) < 0)
        return ERROR_WRITE_FAULT;
    for (unsigned i = 0; i < p.Count; ++i) {
        const auto& e = p.Entries[i];
        if (std::wprintf(L"  pid=%5u ppid=%5u threads=%3u handles=%4u created=0x%016llx name=%ls\n",
                         e.Pid, e.Ppid, e.Threads, e.Handles, e.CreateTime,
                         e.Name[0] ? e.Name : L"(unknown)") < 0) return ERROR_WRITE_FAULT;
    }
    if (Last(p) && std::fflush(stdout) != 0) return ERROR_WRITE_FAULT;
    return ERROR_SUCCESS;
}

// Use the original synchronous process-list contract. The reader process
// never opens a device and receives no request or driver handle.
inline DWORD Fetch(void *device, unsigned start, Page& page) noexcept {
    EAC_PROCESS_LIST_INPUT in{};
    in.Size = sizeof(in);
    in.Magic = EAC_IOCTL_MAGIC;
    in.Version = EAC_GUARD_VERSION;
    in.StartIndex = start;
    in.MaxCount = EAC_MAX_PROCESS_ENTRIES;
    DWORD bytes = 0;
    if (!DeviceIoControl(device, IOCTL_EAC_PROCESS_LIST, &in, sizeof(in),
                         &page, sizeof(page), &bytes, nullptr)) return GetLastError();
    if (bytes != sizeof(page)) return ERROR_INVALID_DATA;
    if (static_cast<LONG>(page.Status) < 0) {
        std::fwprintf(stderr, L"process list status=0x%08x\n", page.Status);
        return ERROR_GEN_FAILURE;
    }
    return ERROR_SUCCESS;
}
inline int Run(HANDLE device, bool shared) {
    DWORD error = shared ? Shared(Fetch, device) : Local(Fetch, device, Print, nullptr);
    if (error) std::fwprintf(stderr, L"process list transport failed (%lu)\n", error);
    return error ? 1 : 0;
}
} // namespace egpages
