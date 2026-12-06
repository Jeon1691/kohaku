import { keygen, seedFromHex, sign as mldsaethSign } from '../mldsaeth.js';

let _secretKey = null;
let _publicKey = null;

export async function init(config) {
    const seed = seedFromHex(config.postQuantumSeed);
    const kp = keygen(seed);
    seed.fill(0);
    _secretKey = kp.secretKey;
    _publicKey = kp.publicKey;
}

export async function sign(messageBytes) {
    if (!_secretKey) throw new Error("Signer not initialized — call init() first");
    return mldsaethSign(_secretKey, messageBytes);
}

export function getPublicKey() {
    if (!_publicKey) throw new Error("Signer not initialized — call init() first");
    return _publicKey;
}

export async function cleanup() {
    // Zero the secret key material before dropping it (best effort in JavaScript).
    if (_secretKey) {
        const { key, s1, s2, t0 } = _secretKey;
        for (const secret of [key, ...s1, ...s2, ...t0]) secret.fill(0);
    }
    _secretKey = null;
    _publicKey = null;
}
