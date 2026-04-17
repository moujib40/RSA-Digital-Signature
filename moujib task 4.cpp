#include <iostream>
#include <string>
#include <functional>
#include <limits>

// ---------- Simple RSA helpers (toy, not secure) ----------

// Fast modular exponentiation: base^exp mod mod
long long modexp(long long base, long long exp, long long mod) {
    long long result = 1;
    base %= mod;
    while (exp > 0) {
        if (exp & 1) {
            result = (result * base) % mod;
        }
        base = (base * base) % mod;
        exp >>= 1;
    }
    return result;
}

// "Hash" function (for demo only). In real life use SHA-256.
long long hashMessage(const std::string &msg, long long n) {
    std::hash<std::string> hasher;
    unsigned long long h = hasher(msg);
    return static_cast<long long>(h % n);
}

int main() {
    // ---------- RSA key setup (fixed, toy example) ----------
    // p = 61, q = 53
    // n = p * q = 3233
    // phi = (p-1)*(q-1) = 3120
    // Choose e = 17 (coprime with phi)
    // d = 2753 (since (e * d) mod phi = 1)
    const long long n = 3233;     // modulus
    const long long e = 17;       // public exponent
    const long long d = 2753;     // private exponent

    std::cout << "=== RSA Digital Signature Demo (Level 1) ===\n\n";

    // ---------- 1. Input & Signature Generation ----------
    std::string message_to_sign;
    std::cout << "Enter message to SIGN: ";
    std::getline(std::cin, message_to_sign);

    long long h = hashMessage(message_to_sign, n);
    long long signature = modexp(h, d, n); // sign: s = h^d mod n

    std::cout << "\nOriginal message: " << message_to_sign << "\n";
    std::cout << "Hashed message (mod n): " << h << "\n";
    std::cout << "Generated RSA signature: " << signature << "\n";

    // ---------- 2. Signature Tampering ----------
    std::cout << "\nYou can now TAMPER with the signature.\n";
    std::cout << "Current signature: " << signature << "\n";
    std::cout << "Enter signature to VERIFY (you may modify it): ";

    long long tampered_signature;
    while (!(std::cin >> tampered_signature)) {
        std::cin.clear();
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        std::cout << "Please enter a valid integer signature: ";
    }
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

    // ---------- 3. Verification ----------
    std::string message_to_verify;
    std::cout << "\nEnter message to VERIFY against the signature: ";
    std::getline(std::cin, message_to_verify);

    long long h_verify = hashMessage(message_to_verify, n);
    long long recovered_hash = modexp(tampered_signature, e, n); // h' = s^e mod n

    std::cout << "\n--- Verification ---\n";
    std::cout << "Message to verify: " << message_to_verify << "\n";
    std::cout << "Computed hash (mod n): " << h_verify << "\n";
    std::cout << "Recovered hash from signature: " << recovered_hash << "\n";

    if (h_verify == recovered_hash) {
        std::cout << "\nResult: SIGNATURE IS VALID.\n";
    } else {
        std::cout << "\nResult: SIGNATURE IS INVALID (message or signature was tampered).\n";
    }

    std::cout << "\nPublic key (e, n) = (" << e << ", " << n << ")\n";
    std::cout << "Private key (d, n) = (" << d << ", " << n << ")\n";

    std::cout << "\nExplanation (short):\n";
    std::cout << "1) Hashing: message -> hash h.\n";
    std::cout << "2) Signing: signature s = h^d mod n (private key).\n";
    std::cout << "3) Verification: compute h' = s^e mod n (public key) and compare with hash(message).\n";

    return 0;
}
