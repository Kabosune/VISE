#pragma once

// Reads the native hash a GTA VI native handler carries in its own code.
//
// A handler starts with `cmp dword ptr [rcx+10h], 0` (83 79 10 00) followed
// by `js` to a block that loads the native's hash with `mov r64, imm64`.
// VISE uses this to check that a catalog RVA really is the handler for the
// hash it is listed under, and to find handlers through .pdata.

#include <cstddef>
#include <cstdint>

namespace vise::core {

// How far into a handler the compare may start, plus its 4 bytes. Most
// handlers have it within the first few bytes; ones that save XMM registers
// first (the sprite draws) have it at byte 36, and
// TASK::TASK_FOLLOW_AND_CONVERSE_WITH_PED (1.0.2.1) at byte 64.
inline constexpr std::size_t native_stub_compare_window = 80u;

enum class NativeStubCheck : std::uint8_t {
    matched,    // the hash block holds the expected hash (or any hash, when none is expected)
    no_compare, // no `cmp dword ptr [rcx+10h], 0` in the compare window
    no_jump,    // no `js` right after the compare, or it leaves the image
    no_hash,    // the jump target holds no `mov r64, imm64`
    other_hash, // the hash block holds a different hash (in NativeStubResult::hash)
};

struct NativeStubResult {
    NativeStubCheck check = NativeStubCheck::no_compare;
    std::uint64_t hash = 0u; // the hash read, when check is matched or other_hash
};

// Reads the handler at `entry`. All pointers must lie in readable memory
// between image_begin and image_end; callers reading live game memory wrap
// this in invoke_guarded. expected_hash 0 accepts the first nonzero hash.
// When function_end is given (the .pdata end of the function), the compare
// and the jump must lie before it, so a short function just before a handler
// cannot borrow that handler's compare and hash.
NativeStubResult read_native_stub_hash(const std::uint8_t* entry,
                                       const std::uint8_t* image_begin,
                                       const std::uint8_t* image_end,
                                       std::uint64_t expected_hash,
                                       const std::uint8_t* function_end = nullptr) noexcept;

// A short reason for logs, e.g. "no handler compare in the first 80 bytes".
const char* native_stub_check_reason(NativeStubCheck check) noexcept;

} // namespace vise::core
