/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Tests importing the keys of RFC 9980 (Post-Quantum Cryptography in
 * OpenPGP), Appendix A: six v6 keys, and one v4 key with a post-quantum
 * encryption subkey. A v6 key is accepted if the library supports the
 * algorithm of its primary key, and refused otherwise. An accepted key
 * is listed and displayed with its fingerprint, sizes and features.
 *
 * The files rfc9980-A.N.1-sec.asc are the Transferable Secret Keys of
 * RFC 9980, Appendix A.N.1, copied from the text of the RFC without the
 * indentation. They are sample keys published in the RFC.
 */

"use strict";

const { RNP } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/RNP.sys.mjs"
);
const { EnigmailKey } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/key.sys.mjs"
);
const { EnigmailKeyRing } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/keyRing.sys.mjs"
);
const { PgpSqliteDb2 } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/sqliteDb.sys.mjs"
);
const { OpenPGPTestUtils } = ChromeUtils.importESModule(
  "resource://testing-common/mail/OpenPGPTestUtils.sys.mjs"
);

const keyDir = "../../../../../test/browser/openpgp/data/keys";

// The fingerprints are those that RFC 9980, Appendix A gives.
const KEYS = [
  {
    file: "rfc9980-A.1.1-sec.asc",
    version: 6,
    fpr: "C789E17D9DBDCA7B3C833A3C063FEB0353F80AD911FE27868FB0645DF803E947",
    algo: "ED25519",
    subFpr: "DAFE0EEBB2675ECFCDC20A23FE89CA5D12E83F527DFA354B6DCF662131A48B9D",
    subAlgo: "ML-KEM-768+X25519",
  },
  {
    file: "rfc9980-A.2.1-sec.asc",
    version: 4,
    fpr: "342E5DB2DE345215CB2C944F7102FFED3B9CF12D",
    algo: "ED25519",
    subFpr: "E51DBFEA51936988B5428FFFA4F95F985ED61A51",
    subAlgo: "ML-KEM-768+X25519",
  },
  {
    file: "rfc9980-A.3.1-sec.asc",
    version: 6,
    fpr: "A3E2E14B6A493FF930FB27321F125E9A6880338BE9FB7DA3AE065EA65793242F",
    algo: "ML-DSA-65+ED25519",
    subFpr: "7DAE8FBCE23022607167AF72A002E774E0CA379A2D7AE072384E1E8FDE3265E4",
    subAlgo: "ML-KEM-768+X25519",
  },
  {
    file: "rfc9980-A.4.1-sec.asc",
    version: 6,
    fpr: "0D7A8BE1410CD68EED4845AB487B4B4CFAECD8EBAD1A1166A84230499200EE20",
    algo: "ML-DSA-87+ED448",
    subFpr: "65090E147A8116AB7F62AB4EC7AAE59D9E6532FEB2AF230C73CDC869FBC60C8F",
    subAlgo: "ML-KEM-1024+X448",
  },
  {
    file: "rfc9980-A.5.1-sec.asc",
    version: 6,
    fpr: "EED4D13FC36C78E48276A93233339C4DD230FD5F6F5C5B82C63D5C0B5E361D92",
    algo: "SLH-DSA-SHAKE-128s",
    subFpr: "3E8745A4BB488779E0F32480FA23F8D0BFD8C2F49D7F74E957E1C2FFC2EF4BFC",
    subAlgo: "ML-KEM-768+X25519",
  },
  {
    file: "rfc9980-A.6.1-sec.asc",
    version: 6,
    fpr: "D54E0307021169F7B88BEB2B76E3AAD0E114BE1A8F982D74DBA9CA51D03537F4",
    algo: "SLH-DSA-SHAKE-128f",
    subFpr: "D8875664256C382DD7F3A5CE05021088922811F5D0B1A1F8C7769944A51B7002",
    subAlgo: "ML-KEM-768+X25519",
  },
  {
    file: "rfc9980-A.7.1-sec.asc",
    version: 6,
    fpr: "72FFF84863AEBA67F0D1D7691173247DD427533B9D7EE76011C6F77F2CE9FA7A",
    algo: "SLH-DSA-SHAKE-256s",
    subFpr: "570A5BBAB93169876A8240DA35A1ADA7BA8A640AABE3AB467C797214844DF15F",
    subAlgo: "ML-KEM-1024+X448",
  },
];

// v2 SEIPD in the Features subpacket (RFC 9580, section 5.2.3.32). All
// keys of Appendix A advertise v1 and v2 SEIPD.
const FEATURE_SEIPDV2 = 0x08;

// The public keys exported in testImportSecretKeys, by fingerprint.
const publicKeyBlocks = new Map();

const cancelPassword = function (win, keyId, resultFlags) {
  resultFlags.canceled = true;
  return "";
};

/**
 * Whether the test expects the key to be imported: a v6 key needs a
 * library that supports the algorithm of its primary key. For the v4
 * key, whether the library supports both of its algorithms.
 *
 * @param {object} k - An entry of KEYS.
 * @returns {boolean}
 */
function expectImport(k) {
  if (k.version == 6) {
    return RNP.supportsPublicKeyAlgorithm(k.algo);
  }
  return (
    RNP.supportsPublicKeyAlgorithm(k.algo) &&
    RNP.supportsPublicKeyAlgorithm(k.subAlgo)
  );
}

/**
 * Check what Thunderbird lists for an imported key.
 *
 * @param {object} k - An entry of KEYS.
 * @param {boolean} secret - Whether the secret key was imported.
 */
function checkListedKey(k, secret) {
  EnigmailKeyRing.clearCache();
  const keyObj = EnigmailKeyRing.getKeyById("0x" + k.fpr);
  Assert.ok(keyObj, `${k.file}: the key should be listed by fingerprint`);
  Assert.equal(keyObj.fpr, k.fpr, `${k.file}: fingerprint`);
  Assert.equal(keyObj.version, k.version, `${k.file}: version`);
  Assert.equal(keyObj.algoSym, k.algo, `${k.file}: algorithm`);
  Assert.equal(
    keyObj.secretAvailable,
    secret,
    `${k.file}: secret key available`
  );

  // A v6 key ID is the first 16 hex digits of the fingerprint, a v4 key
  // ID the last 16 (RFC 9580, section 5.5.4).
  const keyId =
    k.version == 6 ? k.fpr.substring(0, 16) : k.fpr.substring(24, 40);
  Assert.equal(keyObj.keyId, keyId, `${k.file}: key ID`);
  Assert.equal(
    EnigmailKeyRing.getKeyById("0x" + keyId),
    keyObj,
    `${k.file}: the key should be listed by key ID`
  );

  Assert.equal(keyObj.subKeys.length, 1, `${k.file}: one subkey`);
  const sub = keyObj.subKeys[0];
  Assert.equal(sub.fpr, k.subFpr, `${k.file}: subkey fingerprint`);
  Assert.equal(sub.version, k.version, `${k.file}: subkey version`);
  Assert.equal(sub.algoSym, k.subAlgo, `${k.file}: subkey algorithm`);

  checkDisplayedKey(k, keyObj);
}

/**
 * Check how Thunderbird displays an imported key.
 *
 * @param {object} k - An entry of KEYS.
 * @param {EnigmailKeyObj} keyObj - The listed key.
 */
function checkDisplayedKey(k, keyObj) {
  // Groups of four hex digits: 10 for a v4 key, 16 for a v6 key.
  Assert.equal(
    keyObj.fprFormatted,
    k.fpr.match(/.{4}/g).join(" "),
    `${k.file}: formatted fingerprint`
  );

  // Post-quantum keys are shown without a size.
  Assert.greater(keyObj.keySize, 0, `${k.file}: the library reports a size`);
  Assert.equal(
    EnigmailKey.getDisplayKeySize(keyObj.algoSym, keyObj.keySize),
    k.algo == "ED25519" ? keyObj.keySize : "",
    `${k.file}: displayed size`
  );
  Assert.equal(
    EnigmailKey.getDisplayKeySize(
      keyObj.subKeys[0].algoSym,
      keyObj.subKeys[0].keySize
    ),
    "",
    `${k.file}: displayed subkey size`
  );
  if (k.algo != "ED25519") {
    // The virtual size of an RSA key is its size.
    Assert.greater(
      keyObj.getVirtualKeySize(),
      16384,
      `${k.file}: a post-quantum key ranks above RSA keys`
    );
  }

  // The key advertises v2 SEIPD, which a library that reads it supports.
  let advertised = keyObj.features;
  for (const uid of keyObj.userIds) {
    if (uid.type === "uid") {
      advertised |= uid.features;
    }
  }
  Assert.ok(advertised & FEATURE_SEIPDV2, `${k.file}: advertises v2 SEIPD`);
  Assert.ok(
    !RNP.keyObjHasUnsupportedFeatures(keyObj),
    `${k.file}: no unsupported features`
  );
}

add_setup(async function () {
  do_get_profile();

  await OpenPGPTestUtils.initOpenPGP();
});

/**
 * Import each secret key, check how it is listed and that its public
 * key can be exported, then delete it again.
 */
add_task(async function testImportSecretKeys() {
  for (const k of KEYS) {
    const expected = expectImport(k);
    info(`${k.file}: import expected: ${expected}`);

    const block = await IOUtils.readUTF8(
      do_get_file(`${keyDir}/${k.file}`).path
    );
    const result = await RNP.importSecKeyBlockImpl(
      null,
      cancelPassword,
      false,
      block
    );

    if (!expected) {
      EnigmailKeyRing.clearCache();
      if (k.version == 6) {
        Assert.equal(result.exitCode, -1, `${k.file}: should be refused`);
      }
      Assert.ok(
        !EnigmailKeyRing.getKeyById("0x" + k.fpr),
        `${k.file}: should not be listed`
      );
      continue;
    }

    Assert.equal(result.exitCode, 0, `${k.file}: should be imported`);
    // Every key of Appendix A uses algorithms defined by RFC 9580 or RFC
    // 9980, so a library that reads it implements RFC 9580, which makes
    // X25519 mandatory (section 9.1) and so v2 SEIPD a supported feature.
    Assert.ok(
      RNP.supportsPublicKeyAlgorithm("X25519"),
      `${k.file}: the library supports X25519`
    );
    Assert.deepEqual(
      result.fingerprintsWithUnsupportedFeatures,
      [],
      `${k.file}: no warning about unsupported features`
    );
    checkListedKey(k, true);

    const pub = await RNP.getPublicKey("0x" + k.fpr);
    Assert.ok(
      pub.includes("-----BEGIN PGP PUBLIC KEY BLOCK-----"),
      `${k.file}: the public key should be exported`
    );
    publicKeyBlocks.set(k.fpr, pub);

    await RNP.deleteKey(k.fpr, true);
    EnigmailKeyRing.clearCache();
    Assert.ok(
      !EnigmailKeyRing.getKeyById("0x" + k.fpr),
      `${k.file}: should be deleted`
    );
  }
});

/**
 * Import each public key that testImportSecretKeys exported, with an
 * acceptance, and check that the acceptance is recorded.
 */
add_task(async function testImportPublicKeysWithAcceptance() {
  for (const k of KEYS) {
    const pub = publicKeyBlocks.get(k.fpr);
    if (!pub) {
      Assert.ok(!expectImport(k), `${k.file}: was exported`);
      continue;
    }

    const result = await RNP.importPubkeyBlockAutoAcceptImpl(
      null,
      pub,
      "unverified"
    );
    Assert.equal(result.exitCode, 0, `${k.file}: should be imported`);
    checkListedKey(k, false);

    Assert.equal(
      await PgpSqliteDb2.getFingerprintAcceptance(null, k.fpr),
      "unverified",
      `${k.file}: acceptance`
    );
  }
});
