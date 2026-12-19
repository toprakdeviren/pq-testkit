/* Experiment 01.01 — Shor vs. Grover: what changes, and what does not
 * Educational model only. The numbers below are idealized order-of-magnitude
 * figures taken from public analyses, NOT a security guarantee:
 *   - Shor:   factoring / discrete-log fall in time polynomial in the key
 *             length once a large fault-tolerant quantum computer exists.
 *             The exact exponent and the number of logical qubits depend on
 *             the arithmetic, the circuit model and error correction.
 *   - Grover: unstructured key search needs about 2^(k/2) sequential
 *             iterations in the ideal query model. Real attacks pay much more
 *             (deep serial circuits, error correction, memory), so this is a
 *             lower bound on cost, not an estimate of it.
 *   - NIST Categories 1/3/5 are defined relative to reference primitives
 *             (AES-128/192/256 key search); they are NOT bit-security levels.
 */
#include <stdio.h>

int main(void) {
    printf("Public-key schemes (Shor applies; classical estimates per NIST SP 800-57):\n");
    printf("  %-14s classical ~%3d-bit   quantum: broken by a large fault-tolerant machine\n", "RSA-2048", 112);
    printf("  %-14s classical ~%3d-bit   quantum: broken by a large fault-tolerant machine\n", "RSA-3072", 128);
    printf("  %-14s classical ~%3d-bit   quantum: broken by a large fault-tolerant machine\n", "X25519 / P-256", 128);
    printf("  -> a bigger RSA modulus only raises the attacker's polynomial cost.\n");

    printf("\nSymmetric keys (Grover applies; ideal-model iterations ~ 2^(k/2)):\n");
    int sym_keys[3] = { 128, 192, 256 };
    for (int i = 0; i < 3; i++) {
        int k = sym_keys[i];
        printf("  AES-%-3d  key = %3d b   classical search ~2^%-3d   Grover (ideal) ~2^%-3d iterations\n",
               k, k, k, k / 2);
    }
    printf("  -> real Grover cost is higher than the ideal count; margins are judged\n");
    printf("     with depth limits and error-correction overhead in mind.\n");

    printf("\nML-KEM (FIPS 203) parameter sets and NIST security categories:\n");
    printf("  %-12s encapsulation key = %4d B   Category %d  (reference: AES-%d key search)\n", "ML-KEM-512",  800, 1, 128);
    printf("  %-12s encapsulation key = %4d B   Category %d  (reference: AES-%d key search)\n", "ML-KEM-768", 1184, 3, 192);
    printf("  %-12s encapsulation key = %4d B   Category %d  (reference: AES-%d key search)\n", "ML-KEM-1024", 1568, 5, 256);
    printf("  -> a category is a lower-bound benchmark against reference attacks,\n");
    printf("     not a statement of \"128 / 192 / 256 bits\" of security.\n");
    return 0;
}
