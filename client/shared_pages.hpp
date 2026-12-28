#pragma once

#include "pages.hpp"
#include <cstring>
#include <cwchar>
#include <new>
#include <memory>

// One producer and one reader of process-list pages. Only the two Page
// objects are mapped. Slot ownership is transferred by auto-reset events.
namespace egpages {
namespace ipc {

inline constexpr wchar_t readerArg[] = L"--egpages-reader-v1";
enum Index : unsigned {
    Section, Parent, Stop, Ready0, Ready1, Free0, Free1,
    Input, Output, ErrorOutput, HandleCount
};
inline constexpr unsigned protocolHandles = Input;
inline constexpr DWORD mappingBytes = static_cast<DWORD>(sizeof(Page) * 2);
static_assert(sizeof(Page) <= MAXDWORD / 2, "Page must fit in a two-slot section");

struct Handles {
    HANDLE h[HandleCount]{};
    Handles() = default;
    Handles(const Handles&) = delete;
    Handles& operator=(const Handles&) = delete;
    ~Handles() {
        for (HANDLE item : h)
            if (item && item != INVALID_HANDLE_VALUE) CloseHandle(item);
    }
};

struct View {
    void *address;
    explicit View(HANDLE section, DWORD access)
        : address(MapViewOfFile(section, access, 0, 0, mappingBytes)) {}
    View(const View&) = delete;
    View& operator=(const View&) = delete;
    ~View() { if (address) UnmapViewOfFile(address); }
};

inline HANDLE NewMapping() {
    return CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
                              0, mappingBytes, nullptr);
}

inline DWORD CopyHandle(HANDLE original, DWORD rights, BOOL inherit, HANDLE *result) {
    HANDLE copy = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), original, GetCurrentProcess(), &copy,
                         rights, inherit, 0)) return GetLastError();
    *result = copy;
    return ERROR_SUCCESS;
}

// Require a working read view before testing denial, so an invalid handle
// or an exhausted address space cannot accidentally pass this check.
inline DWORD CheckDenied(HANDLE section) {
    View write(section, FILE_MAP_WRITE);
    if (write.address) return ERROR_ACCESS_DENIED;
    const DWORD reason = GetLastError();
    return reason == ERROR_ACCESS_DENIED ? ERROR_SUCCESS : reason;
}

inline DWORD CheckReadOnly() {
    Handles test;
    test.h[Section] = NewMapping();
    if (!test.h[Section]) return GetLastError();
    DWORD error = CopyHandle(test.h[Section], FILE_MAP_READ, FALSE, &test.h[Parent]);
    if (error) return error;
    View read(test.h[Parent], FILE_MAP_READ);
    if (!read.address) return GetLastError();
    return CheckDenied(test.h[Parent]);
}

inline DWORD CreateChannel(Handles& channel) {
    channel.h[Section] = NewMapping();
    if (!channel.h[Section]) return GetLastError();
    channel.h[Stop] = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!channel.h[Stop]) return GetLastError();
    for (unsigned i = Ready0; i <= Free1; ++i) {
        channel.h[i] = CreateEventW(nullptr, FALSE, i >= Free0, nullptr);
        if (!channel.h[i]) return GetLastError();
    }
    return ERROR_SUCCESS;
}

inline DWORD ChildHandles(const Handles& channel, Handles& out) {
    for (unsigned i = 0; i < protocolHandles; ++i) {
        HANDLE original = i == Parent ? GetCurrentProcess() : channel.h[i];
        DWORD rights = i == Section ? FILE_MAP_READ :
                       i >= Free0 ? EVENT_MODIFY_STATE : SYNCHRONIZE;
        const DWORD error = CopyHandle(original, rights, TRUE, &out.h[i]);
        if (error) return error;
    }

    // Explicit streams keep unrelated inheritable handles out of this child.
    // Keep redirection to pipes/files, or open the attached console directly.
    SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    for (unsigned i = Input; i <= ErrorOutput; ++i) {
        const wchar_t *path = L"NUL";
        DWORD access = i == Input ? GENERIC_READ : GENERIC_WRITE;
        if (i == Output) {
            HANDLE stream = GetStdHandle(STD_OUTPUT_HANDLE);
            const DWORD kind = GetFileType(stream);
            if (kind == FILE_TYPE_PIPE || kind == FILE_TYPE_DISK) {
                const DWORD error = CopyHandle(stream, GENERIC_WRITE | SYNCHRONIZE, TRUE, &out.h[i]);
                if (error) return error;
                continue;
            }
            DWORD mode = 0;
            if (kind == FILE_TYPE_CHAR && GetConsoleMode(stream, &mode)) {
                path = L"CONOUT$";
                access |= GENERIC_READ;
            }
        }
        out.h[i] = CreateFileW(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               &sa, OPEN_EXISTING, 0, nullptr);
        if (out.h[i] == INVALID_HANDLE_VALUE) return GetLastError();
    }
    return ERROR_SUCCESS;
}

struct Attributes {
    std::unique_ptr<unsigned char[]> storage;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
    ~Attributes() { if (list) DeleteProcThreadAttributeList(list); }

    DWORD Prepare(Handles& inherited) {
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        if (!bytes) return GetLastError();
        storage.reset(new (std::nothrow) unsigned char[bytes]);
        if (!storage) return ERROR_NOT_ENOUGH_MEMORY;
        auto tmp = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.get());
        if (!InitializeProcThreadAttributeList(tmp, 1, 0, &bytes)) return GetLastError();
        list = tmp;
        if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                       inherited.h, sizeof(inherited.h), nullptr, nullptr))
            return GetLastError();
        return ERROR_SUCCESS;
    }
};

inline DWORD StartReader(const Handles& channel, DWORD timeout, HANDLE& process) {
    constexpr DWORD capacity = 32768;
    std::unique_ptr<wchar_t[]> path(new (std::nothrow) wchar_t[capacity]);
    if (!path) return ERROR_NOT_ENOUGH_MEMORY;
    const DWORD length = GetModuleFileNameW(nullptr, path.get(), capacity);
    if (!length) return GetLastError();
    if (length >= capacity) return ERROR_FILENAME_EXCED_RANGE;

    Handles inherited;
    DWORD error = ChildHandles(channel, inherited);
    if (error) return error;
    Attributes attr;
    error = attr.Prepare(inherited);
    if (error) return error;

    // lpApplicationName identifies the full executable. Only this fixed
    // protocol and the seven restricted handle values enter the command line.
    wchar_t command[384]{};
    int used = swprintf_s(command, L"egpages.exe %ls %lu", readerArg, timeout);
    if (used < 0) return ERROR_INSUFFICIENT_BUFFER;
    for (unsigned i = 0; i < protocolHandles; ++i) {
        const auto value = static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(inherited.h[i]));
        const int n = swprintf_s(command + used, _countof(command) - used, L" %llu", value);
        if (n < 0) return ERROR_INSUFFICIENT_BUFFER;
        used += n;
    }
    STARTUPINFOEXW info{};
    info.StartupInfo.cb = sizeof(info);
    info.StartupInfo.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    info.StartupInfo.wShowWindow = SW_HIDE;
    info.StartupInfo.hStdInput = inherited.h[Input];
    info.StartupInfo.hStdOutput = inherited.h[Output];
    info.StartupInfo.hStdError = inherited.h[ErrorOutput];
    info.lpAttributeList = attr.list;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(path.get(), command, nullptr, nullptr, TRUE,
                        EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr,
                        &info.StartupInfo, &pi)) return GetLastError();
    CloseHandle(pi.hThread);
    process = pi.hProcess;
    return ERROR_SUCCESS;
}

// The child is the private reader created by StartReader. A blocked console
// sink can outlive cancellation, so use a bounded grace period on failure.
struct Child {
    HANDLE process;
    HANDLE stop;
    DWORD timeout;
    ~Child() {
        if (!process) return;
        if (WaitForSingleObject(process, 0) == WAIT_TIMEOUT) {
            SetEvent(stop);
            const DWORD grace = timeout < 1000 ? timeout : 1000;
            if (WaitForSingleObject(process, grace) == WAIT_TIMEOUT) {
                if (TerminateProcess(process, ERROR_CANCELLED))
                    WaitForSingleObject(process, grace);
            }
        }
        CloseHandle(process);
    }
};

inline DWORD ExitStatus(HANDLE process, bool finished) {
    DWORD status = 0;
    if (!GetExitCodeProcess(process, &status)) return GetLastError();
    return !finished && !status ? ERROR_BROKEN_PIPE : status;
}

inline bool ParseUnsigned(const wchar_t *text, ULONG_PTR& value) {
    if (!text || !*text) return false;
    value = 0;
    for (; *text; ++text) {
        if (*text < L'0' || *text > L'9') return false;
        const auto digit = static_cast<ULONG_PTR>(*text - L'0');
        if (value > (~ULONG_PTR{0} - digit) / 10) return false;
        value = value * 10 + digit;
    }
    return true;
}

inline DWORD ReceiveHandles(wchar_t **args, Handles& channel) {
    for (unsigned i = 0; i < protocolHandles; ++i) {
        ULONG_PTR number = 0;
        if (!ParseUnsigned(args[i], number) || !number) return ERROR_INVALID_PARAMETER;
        HANDLE h = reinterpret_cast<HANDLE>(number);
        for (unsigned prev = 0; prev < i; ++prev)
            if (channel.h[prev] == h) return ERROR_INVALID_HANDLE;
        DWORD flags = 0;
        if (!GetHandleInformation(h, &flags) || !(flags & HANDLE_FLAG_INHERIT))
            return ERROR_INVALID_HANDLE;
        channel.h[i] = h;
        if (!SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0)) return GetLastError();
    }
    return ERROR_SUCCESS;
}
} // namespace ipc

inline bool IsReader(int argc, wchar_t **argv) {
    return argc >= 2 && argv && argv[1] && std::wcscmp(argv[1], ipc::readerArg) == 0;
}

inline DWORD Shared(Fill fill, void *source, DWORD timeoutMs = 15000) {
    if (!fill || !timeoutMs || timeoutMs == INFINITE) return ERROR_INVALID_PARAMETER;
    ipc::Handles channel;
    DWORD error = ipc::CreateChannel(channel);
    if (error) return error;
    ipc::View view(channel.h[ipc::Section], FILE_MAP_WRITE);
    if (!view.address) return GetLastError();
    auto *slots = static_cast<Page *>(view.address);
    ipc::Child child{nullptr, channel.h[ipc::Stop], timeoutMs};
    error = ipc::StartReader(channel, timeoutMs, child.process);
    if (error) return error;

    unsigned start = 0, slot = 0;
    for (;;) {
        HANDLE waits[] = {child.process, channel.h[ipc::Free0 + slot]};
        const DWORD w = WaitForMultipleObjects(2, waits, FALSE, timeoutMs);
        if (w == WAIT_FAILED) return GetLastError();
        if (w == WAIT_TIMEOUT) return ERROR_TIMEOUT;
        if (w == WAIT_OBJECT_0) return ipc::ExitStatus(child.process, false);
        if (w != WAIT_OBJECT_0 + 1) return ERROR_INVALID_DATA;
        // The OS writes the existing fixed-size response directly into the
        // free slot. Its consumer cannot acknowledge reuse until it is done.
        Page& page = slots[slot];
        ZeroMemory(&page, sizeof(page));
        error = fill(source, start, page);
        if (error) return error;
        error = Validate(page, start);
        if (error) return error;
        const bool last = Last(page);
        if ((!last && !page.Count) || page.Count > MAXDWORD - start) return ERROR_INVALID_DATA;
        if (!SetEvent(channel.h[ipc::Ready0 + slot])) return GetLastError();
        if (last) {
            const DWORD done = WaitForSingleObject(child.process, timeoutMs);
            if (done == WAIT_FAILED) return GetLastError();
            if (done != WAIT_OBJECT_0) return ERROR_TIMEOUT;
            error = ipc::ExitStatus(child.process, true);
            if (error) return error;
            // A clean process exit without acknowledgement is still a lost page.
            return WaitForSingleObject(waits[1], 0) == WAIT_OBJECT_0 ? ERROR_SUCCESS : ERROR_BROKEN_PIPE;
        }
        start += page.Count;
        slot ^= 1;
    }
}

inline DWORD Reader(int argc, wchar_t **argv, Consume consume, void *context, DWORD timeoutMs = 15000) {
    ULONG_PTR requested = 0;
    if (!consume || !timeoutMs || timeoutMs == INFINITE || !IsReader(argc, argv) ||
        argc != 3 + static_cast<int>(ipc::protocolHandles) ||
        !ipc::ParseUnsigned(argv[2], requested) || !requested || requested >= INFINITE)
        return ERROR_INVALID_PARAMETER;
    if (requested < timeoutMs) timeoutMs = static_cast<DWORD>(requested);
    ipc::Handles channel;
    DWORD error = ipc::ReceiveHandles(argv + 3, channel);
    if (error) return error;
    ipc::View view(channel.h[ipc::Section], FILE_MAP_READ);
    if (!view.address) return GetLastError();
    error = ipc::CheckDenied(channel.h[ipc::Section]);
    if (error) return error;
    const auto *slots = static_cast<const Page *>(view.address);
    std::unique_ptr<Page> snapshot(new (std::nothrow) Page);
    if (!snapshot) return ERROR_NOT_ENOUGH_MEMORY;
    unsigned start = 0, slot = 0;
    for (;;) {
        HANDLE waits[] = {channel.h[ipc::Parent], channel.h[ipc::Stop], channel.h[ipc::Ready0 + slot]};
        const DWORD w = WaitForMultipleObjects(3, waits, FALSE, timeoutMs);
        if (w == WAIT_FAILED) return GetLastError();
        if (w == WAIT_TIMEOUT) return ERROR_TIMEOUT;
        if (w == WAIT_OBJECT_0) return ERROR_BROKEN_PIPE;
        if (w == WAIT_OBJECT_0 + 1) return ERROR_CANCELLED;
        if (w != WAIT_OBJECT_0 + 2) return ERROR_INVALID_DATA;
        // The producing process can still write to its own view. Consume
        // exactly the bytes we validate, even for an unexpected launcher.
        std::memcpy(snapshot.get(), &slots[slot], sizeof(Page));
        const Page& page = *snapshot;
        error = Validate(page, start);
        if (error) return error;
        const bool last = Last(page);
        const unsigned count = page.Count;
        if ((!last && !count) || count > MAXDWORD - start) return ERROR_INVALID_DATA;
        error = consume(context, page);
        if (error) return error;
        // No read of this slot is allowed after acknowledgement.
        if (!SetEvent(channel.h[ipc::Free0 + slot])) return GetLastError();
        if (last) return ERROR_SUCCESS;
        start += count;
        slot ^= 1;
    }
}
} // namespace egpages
