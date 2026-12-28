#pragma once
#include <windows.h>
#include <cwchar>
#include <type_traits>
#include "../src/eac_guard_ioctl.h"

// This channel accepts only process-list output. The writer owns a page until
// publication. A consumer may borrow the const reference only for its callback.
// Callbacks return a Win32 status and must finish before their owner can exit.
namespace egpages {
using Page = EAC_PROCESS_LIST_OUTPUT;
using Fill = DWORD (*)(void *, unsigned start, Page& page);
using Consume = DWORD (*)(void *, const Page& page);
constexpr unsigned MaxProcesses = 1024;
static_assert(sizeof(Page) == 34848 && std::is_trivially_copyable<Page>::value, "Unexpected process page ABI");

inline DWORD Validate(const Page& page, unsigned expectedStart) noexcept {
    if (page.Size != sizeof(Page) || page.Version != EAC_GUARD_VERSION ||
        page.Magic != EAC_RESPONSE_MAGIC || static_cast<LONG>(page.Status) < 0 ||
        page.StartIndex != expectedStart || expectedStart >= MaxProcesses ||
        page.TotalCount > MaxProcesses || page.Count > EAC_MAX_PROCESS_ENTRIES)
        return ERROR_INVALID_DATA;
    // A later query may see fewer processes. A zero-length terminal page
    // after a shrink is valid even when StartIndex exceeds the new total.
    if (!page.Count) return expectedStart >= page.TotalCount ? ERROR_SUCCESS : ERROR_INVALID_DATA;
    if (expectedStart >= page.TotalCount || page.Count > page.TotalCount - expectedStart)
        return ERROR_INVALID_DATA;
    for (unsigned i = 0; i < page.Count; ++i) {
        if (!std::wmemchr(page.Entries[i].Name, L'\0', EAC_PROCESS_NAME_CHARS))
            return ERROR_INVALID_DATA;
    }
    return ERROR_SUCCESS;
}
inline bool Last(const Page& page) noexcept {
    return !page.Count || page.StartIndex + page.Count >= page.TotalCount;
}
} // namespace egpages
