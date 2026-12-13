#include <vise/native_stub.hpp>

#include <algorithm>
#include <cstring>

namespace vise::core {

NativeStubResult read_native_stub_hash(const std::uint8_t* entry,
                                       const std::uint8_t* image_begin,
                                       const std::uint8_t* image_end,
                                       std::uint64_t expected_hash,
                                       const std::uint8_t* function_end) noexcept
{
    NativeStubResult result{};
    if (!entry || !image_begin || !image_end || entry < image_begin || entry >= image_end)
        return result;

    // The compare and the jump must sit inside the handler itself. A caller that knows
    // the function's end (a .pdata entry) passes it, so a short function just before a
    // native handler cannot borrow that handler's compare and hash. The jump target may
    // still lie anywhere in the image.
    const std::uint8_t* code_end = image_end;
    if (function_end) {
        if (function_end <= entry)
            return result;
        code_end = std::min(function_end, image_end);
    }
    const auto avail = static_cast<std::size_t>(code_end - entry);
    if (avail < 6u)
        return result;

    // Locate `cmp dword ptr [rcx+10h], 0` (83 79 10 00) within the handler prologue.
    const std::size_t cmp_limit = std::min(avail, native_stub_compare_window);
    std::size_t cmp_pos = 0u;
    bool found_cmp = false;
    for (std::size_t i = 0u; i + 4u <= cmp_limit; ++i) {
        if (entry[i] == 0x83u && entry[i + 1u] == 0x79u &&
            entry[i + 2u] == 0x10u && entry[i + 3u] == 0x00u) {
            cmp_pos = i + 4u;
            found_cmp = true;
            break;
        }
    }
    if (!found_cmp)
        return result;

    // Follow `js short` (78 rel8) or `js near` (0F 88 rel32) to the embedded hash block.
    result.check = NativeStubCheck::no_jump;
    const std::size_t jmp_limit = std::min(avail, native_stub_compare_window + 16u);
    const auto entry_addr = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(entry));
    std::uint64_t target_addr = 0u;
    bool found_jmp = false;
    for (std::size_t i = cmp_pos; i < cmp_pos + 12u && i + 2u <= jmp_limit; ++i) {
        if (entry[i] == 0x78u) {
            const auto rel8 = static_cast<std::int8_t>(entry[i + 1u]);
            target_addr = entry_addr + static_cast<std::uint64_t>(i + 2u) +
                          static_cast<std::uint64_t>(static_cast<std::int64_t>(rel8));
            found_jmp = true;
            break;
        }
        if (i + 6u <= jmp_limit && entry[i] == 0x0Fu && entry[i + 1u] == 0x88u) {
            std::int32_t rel32 = 0;
            std::memcpy(&rel32, entry + i + 2u, sizeof(rel32));
            target_addr = entry_addr + static_cast<std::uint64_t>(i + 6u) +
                          static_cast<std::uint64_t>(static_cast<std::int64_t>(rel32));
            found_jmp = true;
            break;
        }
    }
    if (!found_jmp)
        return result;

    const auto img_lo = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(image_begin));
    const auto img_hi = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(image_end));
    if (target_addr < img_lo || target_addr >= img_hi)
        return result;

    result.check = NativeStubCheck::no_hash;
    const std::size_t hash_block_avail =
        std::min<std::size_t>(static_cast<std::size_t>(img_hi - target_addr), 24u);
    if (hash_block_avail < 10u)
        return result;

    const auto* hash_block =
        reinterpret_cast<const std::uint8_t*>(static_cast<std::uintptr_t>(target_addr));

    // Match `mov r64, imm64` (48 B8..BF <u64> or 49 B8..BF <u64>).
    for (std::size_t i = 0u; i + 10u <= hash_block_avail; ++i) {
        if ((hash_block[i] == 0x48u || hash_block[i] == 0x49u) &&
            hash_block[i + 1u] >= 0xB8u && hash_block[i + 1u] <= 0xBFu) {
            std::uint64_t imm = 0u;
            std::memcpy(&imm, hash_block + i + 2u, sizeof(imm));
            if (imm == 0u)
                continue;
            if (expected_hash == 0u || imm == expected_hash) {
                result.check = NativeStubCheck::matched;
                result.hash = imm;
                return result;
            }
            if (result.check != NativeStubCheck::other_hash) {
                result.check = NativeStubCheck::other_hash;
                result.hash = imm;
            }
        }
    }
    return result;
}

static_assert(native_stub_compare_window == 80u, "native_stub_check_reason names the window size");

const char* native_stub_check_reason(NativeStubCheck check) noexcept
{
    switch (check) {
    case NativeStubCheck::matched:    return "stub hash matched";
    case NativeStubCheck::no_compare: return "no handler compare in the first 80 bytes";
    case NativeStubCheck::no_jump:    return "no jump to a hash block after the handler compare";
    case NativeStubCheck::no_hash:    return "no hash in the handler's hash block";
    case NativeStubCheck::other_hash: return "stub hash mismatch";
    }
    return "unknown";
}

} // namespace vise::core
