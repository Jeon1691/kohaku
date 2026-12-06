/*
 * ML-DSA-44 with the ZKNOX "ETH" hash substitution, the scheme checked on-chain by
 * ZKNOX_ethdilithium (mldsaeth_* accounts).
 *
 * It is FIPS 204 ML-DSA-44 with every SHAKE128/SHAKE256 call replaced by the Keccak-256
 * counter PRNG below. Parameters, rounding, packing and the NTT are unchanged.
 * Reference: lib/ETHDILITHIUM pythonref (dilithium_py, `ETH` mode) and src/ZKNOX_keccak_prng.sol.
 *
 * Secret intermediates are zeroed after use where this module owns them. JavaScript cannot
 * guarantee erasure (the engine may copy or keep values), so this only narrows the exposure.
 * The code is not constant-time.
 */
import { ethers } from 'ethers';
import { keccak_256 } from '@noble/hashes/sha3';
import { NTT, unpackPublicKey, encodeExpandedKey } from './utils_mldsa.js';

// ML-DSA-44 parameters (FIPS 204, Table 1)
const N = 256;
const Q = 8380417;
const D = 13;                       // dropped bits of t
const K = 4;
const L = 4;
const ETA = 2;
const TAU = 39;
const GAMMA1 = 1 << 17;
const GAMMA2 = (Q - 1) / 88;
const BETA = TAU * ETA;
const OMEGA = 80;
const ALPHA = 2 * GAMMA2;
const W1_RANGE = (Q - 1) / ALPHA;   // number of high-bit values (44)

// Byte lengths (FIPS 204, Algorithms 6 and 7)
const SEED_BYTES = 32;
const RHO_BYTES = 32;
const RHO_PRIME_BYTES = 64;
const KEY_BYTES = 32;
const TR_BYTES = 64;
const MU_BYTES = 64;
const RND_BYTES = 32;
const C_TILDE_BYTES = 32;           // lambda / 4 for lambda = 128
const SEED_HEX_PATTERN = new RegExp(`^(0x)?[0-9a-fA-F]{${2 * SEED_BYTES}}$`);

// M' = 0 || |ctx| || ctx || M with an empty context (FIPS 204, Algorithm 2 line 10 and Algorithm 3 line 5)
const EMPTY_CONTEXT_PREFIX = new Uint8Array([0, 0]);

// Bit widths of the packed encodings (FIPS 204, Algorithms 22-28)
const T1_BITS = 10;                 // bitlen(q - 1) - d
const Z_BITS = 18;                  // 1 + bitlen(gamma1 - 1)
const W1_BITS = 6;                  // bitlen((q - 1) / (2 * gamma2) - 1)
const T1_POLY_BYTES = (N * T1_BITS) / 8;
const Z_POLY_BYTES = (N * Z_BITS) / 8;

export const PUBLIC_KEY_BYTES = RHO_BYTES + K * T1_POLY_BYTES;                 // 1312
export const SIGNATURE_BYTES = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;  // 2420

// Rejection-sampling constants (FIPS 204, Algorithms 14, 15 and 29)
const COEFF_MASK_23 = 0x7fffff;     // CoeffFromThreeBytes keeps 23 bits
const SAMPLE_BYTES = 3;
const ETA2_NIBBLE_LIMIT = 15;       // CoeffFromHalfByte for eta = 2 accepts b < 15
const ETA2_MODULUS = 5;
const NIBBLE_BITS = 4;
const NIBBLE_MASK = 0xf;
const SIGN_BYTES = 8;               // SampleInBall reads 64 sign bits first
const MAX_U16 = 0xffff;             // ExpandMask and RejBoundedPoly append the index as 2 bytes (Algorithms 33 and 34)

// Keccak PRNG layout (ZKNOX_keccak_prng.sol): block_i = keccak256(keccak256(input) || uint64_be(i))
const KECCAK_BYTES = 32;
const COUNTER_BYTES = 8;

/**
 * Counter-mode PRNG over Keccak-256 used by ZKNOX in place of SHAKE: the input is hashed
 * once, then output block i is keccak256(state || uint64_be(i)), read as a byte stream.
 */
class KeccakPRNG {
    constructor(input) {
        this.state = keccak_256(input);
        this.counter = 0n;
        this.block = new Uint8Array(0);
        this.pos = 0;
    }

    read(length) {
        const out = new Uint8Array(length);
        for (let offset = 0; offset < length;) {
            if (this.pos === this.block.length) {
                const seed = new Uint8Array(KECCAK_BYTES + COUNTER_BYTES);
                seed.set(this.state);
                new DataView(seed.buffer).setBigUint64(KECCAK_BYTES, this.counter, false);
                this.counter++;
                this.block = keccak_256(seed);
                this.pos = 0;
            }
            const n = Math.min(length - offset, this.block.length - this.pos);
            out.set(this.block.subarray(this.pos, this.pos + n), offset);
            this.pos += n;
            offset += n;
        }
        return out;
    }
}

const H = (input, length) => new KeccakPRNG(input).read(length);

const concat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let offset = 0;
    for (const p of parts) { out.set(p, offset); offset += p.length; }
    return out;
};

// The Python reference raises past 2^16 - 1; wrapping would reuse a mask (y) in ExpandMask.
const u16le = (x) => {
    if (x > MAX_U16) throw new Error('ML-DSA nonce exceeds 16 bits');
    return new Uint8Array([x & 0xff, x >> 8]);
};

// Zero typed arrays, including those nested in plain arrays. Best effort, see the header.
const wipe = (...items) => {
    for (const item of items) {
        if (Array.isArray(item)) wipe(...item);
        else item?.fill?.(0);
    }
};

/**
 * Parse a 32-byte seed given as exactly 64 hex digits, with an optional 0x prefix.
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function seedFromHex(hex) {
    if (typeof hex !== 'string' || !SEED_HEX_PATTERN.test(hex)) {
        throw new Error('The post-quantum seed must be 32 bytes (64 hex characters)');
    }
    return ethers.getBytes(hex.startsWith('0x') ? hex : '0x' + hex);
}

// ─── Arithmetic mod q ──────────────────────────────────────────────────────

const mod = (a) => { const r = a % Q; return r < 0 ? r + Q : r; };
const centered = (a, m) => { const r = ((a % m) + m) % m; return r > (m >> 1) ? r - m : r; };
const newPoly = () => new Int32Array(N);
const polyMod = (p) => p.map(mod);
const polyAdd = (a, b) => a.map((x, i) => mod(x + b[i]));
const polySub = (a, b) => a.map((x, i) => mod(x - b[i]));
const polyNeg = (a) => a.map((x) => mod(-x));
const pointwise = (a, b) => a.map((x, i) => (x * b[i]) % Q);   // < 2^46: exact in a double
const ntt = (p) => NTT.encode(polyMod(p));
const invNtt = (p) => NTT.decode(Int32Array.from(p));

// A_hat (k x l, NTT domain) times v_hat (l, NTT domain), returned in the normal domain.
function matVecMul(aHat, vHat) {
    return aHat.map((row) => {
        let acc = newPoly();
        for (let j = 0; j < L; j++) acc = polyAdd(acc, pointwise(row[j], vHat[j]));
        return invNtt(acc);
    });
}

// FIPS 204 Algorithm 36 (Decompose) with r0 in (-alpha/2, alpha/2]
function decompose(r) {
    const rp = mod(r);
    let r0 = centered(rp, ALPHA);
    if (rp - r0 === Q - 1) return [0, r0 - 1];
    return [(rp - r0) / ALPHA, r0];
}
const highBits = (r) => decompose(r)[0];
const lowBits = (r) => decompose(r)[1];

// True if any coefficient has |c mod± q| >= bound. Scans every coefficient instead of stopping
// at the first one over the bound, so the time does not depend on where that coefficient is.
const exceeds = (polys, bound) => {
    let over = 0;
    for (const p of polys) for (const c of p) over |= Number(Math.abs(centered(c, Q)) >= bound);
    return over !== 0;
};

// ─── Packing (little-endian bit streams) ──────────────────────────────────

function bitPack(values, bits) {
    const out = new Uint8Array((values.length * bits) / 8);
    let buf = 0, bufLen = 0, pos = 0;
    for (const v of values) {
        buf |= v << bufLen;
        bufLen += bits;
        while (bufLen >= 8) { out[pos++] = buf & 0xff; buf >>>= 8; bufLen -= 8; }
    }
    return out;
}

function bitUnpack(bytes, bits) {
    const mask = (1 << bits) - 1;
    const out = newPoly();
    let buf = 0, bufLen = 0, pos = 0;
    for (const b of bytes) {
        buf |= b << bufLen;
        bufLen += 8;
        while (bufLen >= bits) { out[pos++] = buf & mask; buf >>>= bits; bufLen -= bits; }
    }
    return out;
}

const packZ = (z) => concat(...z.map((p) => bitPack(p.map((c) => mod(GAMMA1 - c)), Z_BITS)));
const packW1 = (w1) => concat(...w1.map((p) => bitPack(p, W1_BITS)));

function packHint(h) {
    const out = new Uint8Array(OMEGA + K);
    let count = 0;
    h.forEach((p, i) => {
        p.forEach((c, j) => { if (c) out[count++] = j; });
        out[OMEGA + i] = count;
    });
    return out;
}

function unpackHint(bytes) {
    const h = Array.from({ length: K }, newPoly);
    let prev = 0;
    for (let i = 0; i < K; i++) {
        const end = bytes[OMEGA + i];
        if (end < prev || end > OMEGA) return null;
        for (let j = prev; j < end; j++) {
            if (j > prev && bytes[j] <= bytes[j - 1]) return null;
            h[i][bytes[j]] = 1;
        }
        prev = end;
    }
    for (let j = prev; j < OMEGA; j++) if (bytes[j] !== 0) return null;
    return h;
}

// ─── Sampling with the Keccak PRNG ────────────────────────────────────────

// ExpandA (FIPS 204, Algorithm 32): A_hat[i][j] from rho || j || i
function expandA(rho) {
    return Array.from({ length: K }, (_, i) => Array.from({ length: L }, (_, j) => {
        const prng = new KeccakPRNG(concat(rho, new Uint8Array([j, i])));
        const p = newPoly();
        for (let n = 0; n < N;) {
            const b = prng.read(SAMPLE_BYTES);
            const t = (b[0] | (b[1] << 8) | (b[2] << 16)) & COEFF_MASK_23;
            if (t < Q) p[n++] = t;
        }
        return p;
    }));
}

// RejBoundedPoly for eta = 2 (FIPS 204, Algorithm 31) from rho' || u16le(index)
function rejBoundedPoly(rhoPrime, index) {
    const prng = new KeccakPRNG(concat(rhoPrime, u16le(index)));
    const p = newPoly();
    for (let n = 0; n < N;) {
        const b = prng.read(1)[0];
        for (const nibble of [b & NIBBLE_MASK, b >> NIBBLE_BITS]) {
            if (n < N && nibble < ETA2_NIBBLE_LIMIT) p[n++] = ETA - (nibble % ETA2_MODULUS);
        }
    }
    return p;
}

// ExpandMask (FIPS 204, Algorithm 34) from rho' || u16le(kappa + i)
function expandMask(rhoPrime, kappa) {
    return Array.from({ length: L }, (_, i) => {
        const v = bitUnpack(new KeccakPRNG(concat(rhoPrime, u16le(kappa + i))).read(Z_POLY_BYTES), Z_BITS);
        return v.map((x) => GAMMA1 - x);
    });
}

// SampleInBall (FIPS 204, Algorithm 29)
function sampleInBall(cTilde) {
    const prng = new KeccakPRNG(cTilde);
    let signs = 0n;
    prng.read(SIGN_BYTES).forEach((b, i) => { signs |= BigInt(b) << BigInt(8 * i); });
    const c = newPoly();
    for (let i = N - TAU; i < N; i++) {
        let j;
        do { j = prng.read(1)[0]; } while (j > i);
        c[i] = c[j];
        c[j] = (signs & 1n) ? -1 : 1;
        signs >>= 1n;
    }
    return c;
}

// ─── Key generation, signing, verification ────────────────────────────────

/**
 * Derive an ML-DSA-44 (ETH) key pair from a 32-byte seed (FIPS 204, Algorithm 6).
 * @param {Uint8Array} seed
 * @returns {{ publicKey: Uint8Array, secretKey: object }} 1312-byte public key and an in-memory secret key
 */
export function keygen(seed) {
    if (seed.length !== SEED_BYTES) throw new Error('The seed must be 32 bytes long');
    const expanded = H(concat(seed, new Uint8Array([K, L])), RHO_BYTES + RHO_PRIME_BYTES + KEY_BYTES);
    const rho = expanded.slice(0, RHO_BYTES);
    const rhoPrime = expanded.slice(RHO_BYTES, RHO_BYTES + RHO_PRIME_BYTES);
    const key = expanded.slice(RHO_BYTES + RHO_PRIME_BYTES);

    const aHat = expandA(rho);
    const s1 = Array.from({ length: L }, (_, i) => rejBoundedPoly(rhoPrime, i));
    const s2 = Array.from({ length: K }, (_, i) => rejBoundedPoly(rhoPrime, L + i));
    const s1Hat = s1.map(ntt);
    const t = matVecMul(aHat, s1Hat).map((p, i) => polyAdd(p, polyMod(s2[i])));

    // Power2Round (FIPS 204, Algorithm 35)
    const t1 = [], t0 = [];
    for (const p of t) {
        const r0 = p.map((c) => centered(c, 1 << D));
        t0.push(r0);
        t1.push(p.map((c, i) => (c - r0[i]) >> D));
    }

    const publicKey = concat(rho, ...t1.map((p) => bitPack(p, T1_BITS)));
    const tr = H(publicKey, TR_BYTES);
    wipe(expanded, rhoPrime, s1Hat, t);
    return { publicKey, secretKey: { rho, key, tr, s1, s2, t0 } };
}

/**
 * Sign a message with an empty context (FIPS 204, Algorithms 2 and 7).
 * @param {object} secretKey - from keygen()
 * @param {Uint8Array} message
 * @param {{ rnd?: Uint8Array }} [opts] - 32 bytes of signing randomness; random by default, zeros for deterministic signing
 * @returns {Uint8Array} 2420-byte signature c_tilde || z || h
 */
export function sign(secretKey, message, opts = {}) {
    const { rho, key, tr, s1, s2, t0 } = secretKey;
    const rnd = opts.rnd ?? crypto.getRandomValues(new Uint8Array(RND_BYTES));
    if (rnd.length !== RND_BYTES) throw new Error('rnd must be 32 bytes');

    const mPrime = concat(EMPTY_CONTEXT_PREFIX, message);
    const mu = H(concat(tr, mPrime), MU_BYTES);
    const rhoPrimeInput = concat(key, rnd, mu);
    const rhoPrime = H(rhoPrimeInput, RHO_PRIME_BYTES);

    const aHat = expandA(rho);
    const s1Hat = s1.map(ntt), s2Hat = s2.map(ntt), t0Hat = t0.map(ntt);

    try {
        for (let kappa = 0; ; kappa += L) {
            let y, cs1, cs2, ct0, z, wMinusCs2;
            try {
                y = expandMask(rhoPrime, kappa);
                const w = matVecMul(aHat, y.map(ntt));
                const w1 = w.map((p) => p.map(highBits));
                const cTilde = H(concat(mu, packW1(w1)), C_TILDE_BYTES);
                const cHat = ntt(sampleInBall(cTilde));

                cs1 = s1Hat.map((p) => invNtt(pointwise(cHat, p)));
                z = y.map((p, i) => polyAdd(polyMod(p), cs1[i]));
                if (exceeds(z, GAMMA1 - BETA)) continue;

                cs2 = s2Hat.map((p) => invNtt(pointwise(cHat, p)));
                wMinusCs2 = w.map((p, i) => polySub(p, cs2[i]));
                if (exceeds(wMinusCs2.map((p) => p.map(lowBits)), GAMMA2 - BETA)) continue;

                ct0 = t0Hat.map((p) => invNtt(pointwise(cHat, p)));
                if (exceeds(ct0, GAMMA2)) continue;

                // MakeHint (FIPS 204, Algorithm 39): does adding -ct0 change the high bits?
                const h = ct0.map((p, i) => {
                    const r = polyAdd(wMinusCs2[i], p);
                    const minusCt0 = polyNeg(p);
                    return r.map((c, j) => (highBits(c) !== highBits(c + minusCt0[j]) ? 1 : 0));
                });
                if (h.reduce((n, p) => n + p.reduce((a, b) => a + b, 0), 0) > OMEGA) continue;

                return concat(cTilde, packZ(z), packHint(h));
            } finally {
                wipe(y, cs1, cs2, ct0, z, wMinusCs2);
            }
        }
    } finally {
        wipe(rhoPrimeInput, rhoPrime, s1Hat, s2Hat, t0Hat);
    }
}

/**
 * Verify a signature with an empty context (FIPS 204, Algorithms 3 and 8).
 * Hint indices must be strictly increasing, as in FIPS 204; ZKNOX_ethdilithium does not check
 * this order, so it also accepts reordered encodings of a valid signature that this rejects.
 * @returns {boolean} false for a malformed public key or signature
 */
export function verify(publicKey, message, signature) {
    if (publicKey.length !== PUBLIC_KEY_BYTES || signature.length !== SIGNATURE_BYTES) return false;
    const { rho, t1 } = unpackPublicKey(publicKey);
    const cTilde = signature.subarray(0, C_TILDE_BYTES);
    const z = Array.from({ length: L }, (_, i) => bitUnpack(
        signature.subarray(C_TILDE_BYTES + i * Z_POLY_BYTES, C_TILDE_BYTES + (i + 1) * Z_POLY_BYTES), Z_BITS,
    ).map((x) => GAMMA1 - x));
    const h = unpackHint(signature.subarray(C_TILDE_BYTES + L * Z_POLY_BYTES));
    if (!h || exceeds(z, GAMMA1 - BETA)) return false;

    const tr = H(publicKey, TR_BYTES);
    const mu = H(concat(tr, EMPTY_CONTEXT_PREFIX, message), MU_BYTES);
    const cHat = ntt(sampleInBall(cTilde));
    const aZ = matVecMul(expandA(rho), z.map(ntt));
    const w1 = aZ.map((p, i) => {
        const ct1 = invNtt(pointwise(cHat, ntt(t1[i].map((c) => c << D))));
        // UseHint (FIPS 204, Algorithm 40)
        return polySub(p, ct1).map((r, j) => {
            const [r1, r0] = decompose(r);
            if (!h[i][j]) return r1;
            return r0 > 0 ? (r1 + 1) % W1_RANGE : (r1 - 1 + W1_RANGE) % W1_RANGE;
        });
    });
    const expected = H(concat(mu, packW1(w1)), C_TILDE_BYTES);
    return expected.every((b, i) => b === cTilde[i]);
}

/**
 * Encode an ML-DSA-44 (ETH) public key for ZKNOX_ethdilithium.setKey (see encodeExpandedKey
 * in utils_mldsa.js), with A_hat and tr from the Keccak PRNG.
 * @param {Uint8Array} publicKey - 1312-byte public key
 * @returns {string} hex
 */
export function toExpandedEncodedBytes(publicKey) {
    const { rho, t1 } = unpackPublicKey(publicKey);
    return encodeExpandedKey(expandA(rho), H(publicKey, TR_BYTES), t1);
}
