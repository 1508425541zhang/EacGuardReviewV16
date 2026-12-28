#pragma once
#include "pages.hpp"
#include <atomic>
#include <memory>
#include <new>
#include <system_error>
#include <thread>

// DeviceIoControl stays synchronous on the caller's existing handle. Only ready
// page numbers are posted to this process-local completion port. There is one
// producer and one consumer, so output order is the device's pagination order.
namespace egpages {
namespace local {
struct Channel {
    Page pages[2]{};
    HANDLE port = nullptr;
    HANDLE recycled[2]{};
    HANDLE stopped = nullptr;
    std::atomic<DWORD> failed{ERROR_SUCCESS};

    Channel() = default;
    Channel(const Channel&) = delete;
    Channel& operator=(const Channel&) = delete;
    ~Channel() {
        if (port) CloseHandle(port);
        if (stopped) CloseHandle(stopped);
        for (auto h : recycled) if (h) CloseHandle(h);
    }
    DWORD open() noexcept {
        port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
        if (!port) return GetLastError();
        stopped = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!stopped) return GetLastError();
        for (auto& h : recycled) {
            h = CreateEventW(nullptr, FALSE, TRUE, nullptr);
            if (!h) return GetLastError();
        }
        return ERROR_SUCCESS;
    }
    void fail(DWORD error) noexcept {
        if (!error) return;
        DWORD none = ERROR_SUCCESS;
        failed.compare_exchange_strong(none, error);
    }
    DWORD read(Consume consume, void *context, DWORD timeout) {
        unsigned next = 0, slot = 0;
        for (;;) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            OVERLAPPED *operation = nullptr;
            if (!GetQueuedCompletionStatus(port, &bytes, &key, &operation, timeout)) {
                DWORD error = GetLastError();
                return error == WAIT_TIMEOUT ? ERROR_TIMEOUT : error;
            }
            if (failed.load()) return failed.load();
            if (bytes != sizeof(Page) || key != slot + 1u || operation) return ERROR_INVALID_DATA;
            const Page& p = pages[slot];
            DWORD error = Validate(p, next);
            if (error) return error;
            error = consume(context, p);
            if (error) return error;
            const bool last = Last(p);
            next += p.Count;
            // No access to p after recycling the slot.
            if (!SetEvent(recycled[slot])) return GetLastError();
            if (last) return ERROR_SUCCESS;
            slot ^= 1u;
        }
    }
    DWORD write(Fill fill, void *source, DWORD timeout) {
        unsigned start = 0, slot = 0;
        for (;;) {
            HANDLE waits[] = { stopped, recycled[slot] };
            const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, timeout);
            if (wait == WAIT_OBJECT_0) return failed.load() ? failed.load() : ERROR_BROKEN_PIPE;
            if (wait != WAIT_OBJECT_0 + 1) return wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
            Page& p = pages[slot];
            ZeroMemory(&p, sizeof(p));
            DWORD error = fill(source, start, p);
            if (error) return error;
            error = Validate(p, start);
            if (error) return error;
            const bool last = Last(p);
            start += p.Count;
            if (failed.load()) return failed.load();
            if (!PostQueuedCompletionStatus(port, sizeof(Page), slot + 1u, nullptr)) return GetLastError();
            if (last) return ERROR_SUCCESS;
            slot ^= 1u;
        }
    }
};
} // namespace local

inline DWORD Local(Fill fill, void *source, Consume consume, void *context, DWORD timeoutMs = 15000) {
    if (!fill || !consume || !timeoutMs || timeoutMs == INFINITE) return ERROR_INVALID_PARAMETER;
    std::unique_ptr<local::Channel> c(new (std::nothrow) local::Channel());
    if (!c) return ERROR_OUTOFMEMORY;
    DWORD error = c->open();
    if (error) return error;
    std::thread reader;
    try {
        reader = std::thread([&] {
            try { c->fail(c->read(consume, context, timeoutMs)); }
            catch (const std::bad_alloc&) { c->fail(ERROR_OUTOFMEMORY); }
            catch (...) { c->fail(ERROR_UNHANDLED_EXCEPTION); }
            SetEvent(c->stopped);
        });
    } catch (const std::system_error&) {
        return ERROR_NOT_ENOUGH_MEMORY;
    } catch (const std::bad_alloc&) {
        return ERROR_OUTOFMEMORY;
    }
    try { c->fail(c->write(fill, source, timeoutMs)); }
    catch (const std::bad_alloc&) { c->fail(ERROR_OUTOFMEMORY); }
    catch (...) { c->fail(ERROR_UNHANDLED_EXCEPTION); }
    // A failed writer wakes an idle reader. A running callback always finishes
    // before its slot, context or handles are reclaimed.
    if (c->failed.load()) PostQueuedCompletionStatus(c->port, 0, 0, nullptr);
    reader.join();
    return c->failed.load();
}
} // namespace egpages
