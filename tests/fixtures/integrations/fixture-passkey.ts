import { createHash, generateKeyPairSync, sign } from "node:crypto";

export function fixturePasskey(origin: string) {
  const passkey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const credentialId = Buffer.alloc(24, 8).toString("base64url");
  const publicKeyJwkJson = JSON.stringify(passkey.publicKey.export({ format: "jwk" }));
  const digest = (value: string | Buffer) => createHash("sha256").update(value).digest();
  let count = 0;
  function signAssertion(opts: { challenge: string; rpId: string }) {
    const client = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: opts.challenge, origin, crossOrigin: false }));
    const authenticator = Buffer.alloc(37);
    digest(opts.rpId).copy(authenticator);
    authenticator[32] = 5;
    authenticator.writeUInt32BE(++count, 33);
    const signature = sign("sha256", Buffer.concat([authenticator, digest(client)]),
      { key: passkey.privateKey, dsaEncoding: "ieee-p1363" });
    return { challenge: opts.challenge, credentialId, clientDataJSON: client.toString("base64url"),
      authenticatorData: authenticator.toString("base64url"), signature: signature.toString("base64url") };
  }
  return { credentialId, publicKeyJwkJson, signAssertion };
}
