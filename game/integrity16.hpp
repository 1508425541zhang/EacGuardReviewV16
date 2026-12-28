#pragma once
#include <string>

namespace eg16 {
enum class Verdict { verified, incomplete, mismatch };
struct Result {
    Verdict verdict;
    unsigned files, modules, sections;
    std::wstring detail;
};
// Run on a worker, outside loader callbacks. No PID, remote handle, address
// or raw byte interface. Optionally pass EG_GAME_MANIFEST_SHA256 from a
// trusted launcher before first use. Without a pin this measures consistency
// with the local manifest only, not its origin or publisher.
Result VerifyGameIntegrity() noexcept;
}
