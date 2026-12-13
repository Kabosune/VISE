#include <vise/native_stub.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string_view>

namespace {

using vise::core::native_stub_check_reason;
using vise::core::native_stub_compare_window;
using vise::core::NativeStubCheck;
using vise::core::NativeStubResult;
using vise::core::read_native_stub_hash;

#define CHECK(...)                                                                 \
    do {                                                                           \
        if (!(__VA_ARGS__)) {                                                      \
            std::fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #__VA_ARGS__); \
            return false;                                                          \
        }                                                                          \
    } while (false)

// TASK::TASK_FOLLOW_AND_CONVERSE_WITH_PED. On 1.0.2.1 its handler has the
// compare at byte 64, past the 64 bytes VISE used to search.
constexpr std::uint64_t follow_and_converse_hash = 0x18C6D4AAB7600333ull;
constexpr std::uint64_t other_native_hash = 0x1122334455667788ull;

constexpr std::size_t handler_offset = 16u;
constexpr std::size_t hash_block_offset = 120u; // in reach of a short js from any compare position

// A small fake image: int3 filler, a handler at handler_offset whose
// `cmp dword ptr [rcx+10h], 0` sits after `compare_at` bytes of other
// prologue code, a `js` to a hash block, and `mov rax, imm64` there.
struct FakeImage {
    std::array<std::uint8_t, 512> bytes{};

    explicit FakeImage(std::size_t compare_at,
                       std::uint64_t hash = follow_and_converse_hash,
                       bool near_jump = false)
    {
        bytes.fill(0xCCu);
        std::uint8_t* handler = bytes.data() + handler_offset;
        std::memset(handler, 0x90u, compare_at); // stands in for the register saves
        std::size_t at = compare_at;
        const std::uint8_t cmp[] = {0x83u, 0x79u, 0x10u, 0x00u};
        std::memcpy(handler + at, cmp, sizeof(cmp));
        at += sizeof(cmp);
        const std::size_t target = hash_block_offset;
        if (near_jump) {
            handler[at] = 0x0Fu;
            handler[at + 1u] = 0x88u;
            const auto rel32 =
                static_cast<std::int32_t>(target - (handler_offset + at + 6u));
            std::memcpy(handler + at + 2u, &rel32, sizeof(rel32));
        } else {
            handler[at] = 0x78u;
            handler[at + 1u] = static_cast<std::uint8_t>(
                static_cast<std::int8_t>(target - (handler_offset + at + 2u)));
        }
        bytes[target] = 0x48u;
        bytes[target + 1u] = 0xB8u; // mov rax, imm64
        std::memcpy(bytes.data() + target + 2u, &hash, sizeof(hash));
    }

    const std::uint8_t* begin() const noexcept { return bytes.data(); }
    const std::uint8_t* end() const noexcept { return bytes.data() + bytes.size(); }
    const std::uint8_t* handler() const noexcept { return bytes.data() + handler_offset; }
};

NativeStubResult read(const FakeImage& image,
                      std::uint64_t expected = follow_and_converse_hash,
                      const std::uint8_t* function_end = nullptr)
{
    return read_native_stub_hash(image.handler(), image.begin(), image.end(), expected,
                                 function_end);
}

bool test_compare_at_byte_64_is_found()
{
    // The 1.0.2.1 layout: verified=6828, skipped=1 "[stub hash mismatch]" before.
    const FakeImage image(64u);
    const NativeStubResult result = read(image);
    CHECK(result.check == NativeStubCheck::matched);
    CHECK(result.hash == follow_and_converse_hash);

    // With the function's .pdata end past the jump, it still matches.
    const NativeStubResult bounded = read(image, follow_and_converse_hash, image.handler() + 80u);
    CHECK(bounded.check == NativeStubCheck::matched);
    return true;
}

bool test_compare_positions_across_the_window()
{
    const std::size_t last = native_stub_compare_window - 4u;
    for (std::size_t at = 0u; at <= last; ++at) {
        const NativeStubResult result = read(FakeImage(at));
        CHECK(result.check == NativeStubCheck::matched);
        CHECK(read(FakeImage(at, follow_and_converse_hash, true)).check ==
              NativeStubCheck::matched);
    }
    // One byte further and the compare is out of reach.
    const NativeStubResult past = read(FakeImage(last + 1u));
    CHECK(past.check == NativeStubCheck::no_compare);
    CHECK(past.hash == 0u);
    return true;
}

bool test_function_end_bounds_the_compare()
{
    // A short function that ends before the compare cannot borrow it.
    const FakeImage image(64u);
    const NativeStubResult result = read(image, follow_and_converse_hash, image.handler() + 60u);
    CHECK(result.check == NativeStubCheck::no_compare);
    CHECK(read(image, follow_and_converse_hash, image.handler()).check ==
          NativeStubCheck::no_compare);
    return true;
}

bool test_reasons_tell_failures_apart()
{
    // A different hash in the handler is the only real mismatch, and says what it found.
    const NativeStubResult other = read(FakeImage(8u, other_native_hash));
    CHECK(other.check == NativeStubCheck::other_hash);
    CHECK(other.hash == other_native_hash);
    CHECK(std::string_view(native_stub_check_reason(other.check)) == "stub hash mismatch");

    // No hash wanted (the .pdata scan): the handler's own hash comes back.
    const NativeStubResult any = read(FakeImage(8u, other_native_hash), 0u);
    CHECK(any.check == NativeStubCheck::matched);
    CHECK(any.hash == other_native_hash);

    FakeImage no_jump(8u);
    no_jump.bytes[handler_offset + 12u] = 0x90u; // the js
    CHECK(read(no_jump).check == NativeStubCheck::no_jump);

    FakeImage no_hash(8u);
    no_hash.bytes[hash_block_offset] = 0x90u; // the mov's REX prefix
    CHECK(read(no_hash).check == NativeStubCheck::no_hash);

    FakeImage zero_hash(8u, 0u);
    CHECK(read(zero_hash).check == NativeStubCheck::no_hash);

    CHECK(std::string_view(native_stub_check_reason(NativeStubCheck::no_compare)) ==
          "no handler compare in the first 80 bytes");
    return true;
}

bool test_rejects_bad_arguments()
{
    const FakeImage image(0u);
    CHECK(read_native_stub_hash(nullptr, image.begin(), image.end(), 0u).check ==
          NativeStubCheck::no_compare);
    CHECK(read_native_stub_hash(image.end(), image.begin(), image.end(), 0u).check ==
          NativeStubCheck::no_compare);
    CHECK(read_native_stub_hash(image.end() - 4, image.begin(), image.end(), 0u).check ==
          NativeStubCheck::no_compare);
    return true;
}

} // namespace

int main()
{
    if (!test_compare_at_byte_64_is_found())
        return 1;
    if (!test_compare_positions_across_the_window())
        return 1;
    if (!test_function_end_bounds_the_compare())
        return 1;
    if (!test_reasons_tell_failures_apart())
        return 1;
    if (!test_rejects_bad_arguments())
        return 1;
    std::puts("VISE native stub tests passed");
    return 0;
}
