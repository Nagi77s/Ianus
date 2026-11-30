// C++ specifics the lexer must handle without losing track of lines.
#include <string>

constexpr long kIterations = 1'000'000;        // digit separators

const std::string kDoc = R"doc(
    Never call MD5_Init() or RSA_new() here: this is documentation.
)doc";

void sign(const unsigned char *d, std::size_t n) {
    crypto_sign_detached(nullptr, nullptr, d, n, nullptr);   // QUANTUM-SIGNATURE (libsodium)
}
