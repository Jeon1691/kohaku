import { keygen, seedFromHex } from '../mldsaeth.js';

export async function getPublicKey(config) {
    const { publicKey } = keygen(seedFromHex(config.postQuantumSeed));
    console.log("✅ ML-DSA-44 (ETH) public key generated (" + publicKey.length + " bytes)");
    return publicKey;
}
