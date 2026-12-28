import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { isoCBOR } from '@simplewebauthn/server/helpers';
const sha = (b: string | Buffer) => createHash('sha256').update(b).digest();
/** A security key in software, for tests. */
export class SoftKey {
  id = randomBytes(16).toString('base64url'); n = 0; pub: Buffer; #k;
  constructor() {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' }); this.#k = privateKey;
    const j = publicKey.export({ format: 'jwk' });
    this.pub = Buffer.from(isoCBOR.encode(new Map<number, any>([[1, 2], [3, -7], [-1, 1], [-2, new Uint8Array(Buffer.from(j.x!, 'base64url'))], [-3, new Uint8Array(Buffer.from(j.y!, 'base64url'))]])));
  }
  answer(options: any, { origin = 'http://localhost:4100', uv = true } = {}) {
    const client = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: options.challenge, origin, crossOrigin: false }));
    const c = Buffer.alloc(4); c.writeUInt32BE(++this.n);
    const auth = Buffer.concat([sha('localhost'), Buffer.from([uv ? 5 : 1]), c]);
    return { id: this.id, rawId: this.id, type: 'public-key', clientExtensionResults: {}, response: { clientDataJSON: client.toString('base64url'), authenticatorData: auth.toString('base64url'), signature: sign('sha256', Buffer.concat([auth, sha(client)]), this.#k).toString('base64url') } };
  }
}
