/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Tests using the keys of RFC 9980 (Post-Quantum Cryptography in
 * OpenPGP) through RNP.encryptAndOrSign(), RNP.decrypt() and
 * RNP.verifyDetached(): encrypting to them, signing with them,
 * decrypting and verifying, the choice of the recipient subkey, and the
 * message for a combination of recipients the library can't encrypt to.
 *
 * Each part runs only if the library supports the algorithms; a library
 * that doesn't must refuse the keys (see test_rfc9980Keys.js).
 *
 * rfc9980-A.N.1-sec.asc are the sample keys of RFC 9980, Appendix A.
 * pqc-choice-v4-sec.asc and pqc-choice-v6-sec.asc are synthetic keys
 * made for this test with sequoia-openpgp 2.5.1, without a passphrase:
 * each has a post-quantum encryption subkey created on
 * 2026-01-01 01:00 UTC and a classic one created a day later.
 */

"use strict";

const { RNP } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/RNP.sys.mjs"
);
const { EnigmailConstants } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/constants.sys.mjs"
);
const { EnigmailKeyRing } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/keyRing.sys.mjs"
);
const { OpenPGPTestUtils } = ChromeUtils.importESModule(
  "resource://testing-common/mail/OpenPGPTestUtils.sys.mjs"
);

const keyDir = "../../../../../test/browser/openpgp/data/keys";

// The user ID of every key of RFC 9980, Appendix A.
const PQC_EMAIL = "pqc-test-key@example.com";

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

// Keys with a post-quantum and a newer classic encryption subkey.
const CHOICE_KEYS = [
  {
    file: "pqc-choice-v4-sec.asc",
    email: "pqc-choice-v4@example.com",
    version: 4,
    fpr: "E20169728074A366113122468A59D3B178502976",
    algo: "EDDSA",
    pqcFpr: "6DF8713504544D7B38CA81BDEA7383B21CC5909D",
    pqcAlgo: "ML-KEM-768+X25519",
    classicFpr: "534AE41D3C4DBCFA0F8D30BEF4627522C97769E6",
  },
  {
    file: "pqc-choice-v6-sec.asc",
    email: "pqc-choice-v6@example.com",
    version: 6,
    fpr: "274899C9C81D70371F28370FF79B7852E7B5C996F9C6893DFE628D19C7725915",
    algo: "ED25519",
    pqcFpr: "4C12F03DA1902D6CDE41BC10C3BB8CF3C008126F69C13C679F710791B8A07BF3",
    pqcAlgo: "ML-KEM-1024+X448",
    classicFpr:
      "3186D54E614F8FC8044B6193149BD04F0A945EB6AE909CE4A473CD99BF3FD821",
  },
];

// Alice's key advertises SEIPD version 1 only (RFC 9580, section
// 5.2.3.32).
const ALICE_FILE = "alice@openpgp.example-0xf231550c4f47e38e-pub.asc";
const ALICE_EMAIL = "alice@openpgp.example";

const TEXT = "Post-quantum test message.\r\nSecond line.\r\n";

// The keys have no passphrase.
const cancelPassword = function (win, keyId, resultFlags) {
  resultFlags.canceled = true;
  return "";
};

/**
 * The key ID of a key: the first 16 hex digits of a v6 fingerprint, the
 * last 16 of a v4 fingerprint (RFC 9580, section 5.5.4).
 *
 * @param {string} fpr - The fingerprint.
 * @returns {string}
 */
function keyIdOf(fpr) {
  return fpr.length == 64 ? fpr.substring(0, 16) : fpr.substring(24, 40);
}

/**
 * Whether the library supports all algorithms of a key of KEYS.
 *
 * @param {object} k - An entry of KEYS.
 * @returns {boolean}
 */
function supported(k) {
  return (
    RNP.supportsPublicKeyAlgorithm(k.algo) &&
    RNP.supportsPublicKeyAlgorithm(k.subAlgo)
  );
}

/**
 * Import a secret key of the test data and accept it as a personal key.
 *
 * @param {string} file - File name in keyDir.
 * @returns {Promise<boolean>} true if the key was imported.
 */
async function importOwnKey(file) {
  const block = await IOUtils.readUTF8(do_get_file(`${keyDir}/${file}`).path);
  const result = await RNP.importSecKeyBlockImpl(
    null,
    cancelPassword,
    false,
    block
  );
  if (result.exitCode !== 0 || !result.importedKeys?.length) {
    return false;
  }
  EnigmailKeyRing.updateKeys(result.importedKeys);
  EnigmailKeyRing.clearCache();
  await OpenPGPTestUtils.updateKeyIdAcceptance(
    result.importedKeys.slice(),
    OpenPGPTestUtils.ACCEPTANCE_PERSONAL
  );
  return true;
}

/**
 * Arguments for RNP.encryptAndOrSign().
 *
 * @param {object} changes - Arguments that differ from the defaults.
 * @returns {object}
 */
function cryptArgs(changes) {
  return {
    aliasKeys: new Map(),
    armor: true,
    bcc: [],
    encrypt: false,
    encryptToSender: false,
    sender: "",
    senderKeyIsExternal: false,
    sigTypeClear: false,
    sigTypeDetached: false,
    sign: false,
    signatureHash: "SHA256",
    to: [],
    ...changes,
  };
}

/**
 * Decrypt and verify a message with RNP.decrypt().
 *
 * @param {string} data - The message.
 * @param {string} fromAddr - The sender's email address.
 * @returns {Promise<DecryptVerifyResult>}
 */
function decrypt(data, fromAddr) {
  return RNP.decrypt(data, {
    fromAddr,
    maxOutputLength: data.length * 100,
    noOutput: false,
    uiFlags: EnigmailConstants.UI_PGP_MIME,
    verifyOnly: false,
    msgDate: new Date(),
  });
}

/**
 * Check that a result reports a good signature by the given key, made
 * by the owner of the receiving profile.
 *
 * @param {DecryptVerifyResult} result
 * @param {object} k - An entry of KEYS.
 * @param {string} what - What is checked, for the messages.
 */
function checkGoodOwnSignature(result, k, what) {
  Assert.ok(
    result.statusFlags & EnigmailConstants.GOOD_SIGNATURE,
    `${k.file}, ${what}: good signature (flags ${result.statusFlags})`
  );
  Assert.ok(
    !(result.statusFlags & EnigmailConstants.BAD_SIGNATURE),
    `${k.file}, ${what}: not a bad signature`
  );
  Assert.ok(
    result.extStatusFlags & EnigmailConstants.EXT_SELF_IDENTITY,
    `${k.file}, ${what}: signed by a personal key`
  );
  // The keys of Appendix A sign with the primary key.
  Assert.equal(result.keyId, keyIdOf(k.fpr), `${k.file}, ${what}: signer`);
}

add_setup(async function () {
  do_get_profile();

  await OpenPGPTestUtils.initOpenPGP();

  await OpenPGPTestUtils.importPublicKey(
    null,
    do_get_file(`${keyDir}/${ALICE_FILE}`)
  );
});

/**
 * For each key of Appendix A: encrypt to it and sign with it, decrypt
 * and verify; make a detached signature and verify it; make a cleartext
 * signature and verify it.
 */
add_task(async function testEncryptSignDecryptVerify() {
  for (const k of KEYS) {
    if (!supported(k)) {
      // test_rfc9980Keys.js checks that such a key is refused.
      info(`${k.file}: the library doesn't support ${k.algo}, ${k.subAlgo}`);
      continue;
    }
    Assert.ok(await importOwnKey(k.file), `${k.file}: should be imported`);
    const sender = "0x" + keyIdOf(k.fpr);

    // The encryption subkey is the one encrypted to.
    Assert.equal(
      RNP.getSuitableEncryptKeyFprByFpr(k.fpr),
      k.subFpr,
      `${k.file}: the key to encrypt to`
    );

    // Encrypted and signed, to the own email address.
    const encryptResult = {};
    const encrypted = await RNP.encryptAndOrSign(
      TEXT,
      cryptArgs({ encrypt: true, sign: true, sender, to: [`<${PQC_EMAIL}>`] }),
      encryptResult
    );
    Assert.equal(encryptResult.exitCode, 0, `${k.file}: encrypted`);
    Assert.ok(
      encrypted.startsWith("-----BEGIN PGP MESSAGE-----"),
      `${k.file}: an armored message`
    );

    let result = await decrypt(encrypted, PQC_EMAIL);
    Assert.equal(result.exitCode, 0, `${k.file}: decrypted`);
    Assert.equal(result.decryptedData, TEXT, `${k.file}: the text`);
    Assert.ok(
      result.statusFlags & EnigmailConstants.DECRYPTION_OKAY,
      `${k.file}: decryption okay`
    );
    Assert.ok(
      result.extStatusFlags & EnigmailConstants.EXT_INTEGRITY_PROTECTED,
      `${k.file}: integrity protected`
    );
    Assert.equal(
      result.encToDetails.myRecipKey.keyId,
      keyIdOf(k.subFpr),
      `${k.file}: decrypted with the subkey`
    );
    Assert.equal(
      result.encToDetails.myRecipKey.primaryKeyId,
      keyIdOf(k.fpr),
      `${k.file}: the subkey's primary key`
    );
    checkGoodOwnSignature(result, k, "encrypted and signed");

    // Detached signature, as for a PGP/MIME signed message.
    const sigResult = {};
    const signature = await RNP.encryptAndOrSign(
      TEXT,
      cryptArgs({ sign: true, sigTypeDetached: true, sender }),
      sigResult
    );
    Assert.equal(sigResult.exitCode, 0, `${k.file}: signed`);
    result = await RNP.verifyDetached(TEXT, signature, PQC_EMAIL, new Date());
    checkGoodOwnSignature(result, k, "detached signature");

    result = await RNP.verifyDetached(
      TEXT.replace("Second", "Third"),
      signature,
      PQC_EMAIL,
      new Date()
    );
    Assert.ok(
      result.statusFlags & EnigmailConstants.BAD_SIGNATURE,
      `${k.file}: the signature of another text is bad`
    );
    Assert.ok(
      !(result.statusFlags & EnigmailConstants.GOOD_SIGNATURE),
      `${k.file}: the signature of another text is not good`
    );

    // Cleartext signature, as for an inline signed message.
    const clearResult = {};
    const clearSigned = await RNP.encryptAndOrSign(
      TEXT,
      cryptArgs({ sign: true, sigTypeClear: true, sender }),
      clearResult
    );
    Assert.equal(clearResult.exitCode, 0, `${k.file}: cleartext signed`);
    Assert.ok(
      clearSigned.startsWith("-----BEGIN PGP SIGNED MESSAGE-----"),
      `${k.file}: a cleartext signed message`
    );
    result = await decrypt(clearSigned, PQC_EMAIL);
    Assert.ok(
      result.decryptedData.includes("Second line."),
      `${k.file}: the cleartext`
    );
    checkGoodOwnSignature(result, k, "cleartext signature");

    await OpenPGPTestUtils.removeKeyById("0x" + k.fpr, true);
  }
});

/**
 * A recipient with a post-quantum encryption subkey that the library
 * supports and a newer classic one: the post-quantum subkey is encrypted
 * to (RFC 9980, section 3.1). Without support, the classic one.
 */
add_task(async function testRecipientSubkeyChoice() {
  for (const k of CHOICE_KEYS) {
    if (!(await importOwnKey(k.file))) {
      info(`${k.file}: not imported`);
      Assert.ok(
        !RNP.supportsPublicKeyAlgorithm(k.algo) ||
          !RNP.supportsPublicKeyAlgorithm(k.pqcAlgo),
        `${k.file}: only a library without ${k.algo} or ${k.pqcAlgo} may refuse the key`
      );
      continue;
    }

    const pqc = RNP.supportsPublicKeyAlgorithm(k.pqcAlgo);
    info(`${k.file}: the library supports ${k.pqcAlgo}: ${pqc}`);
    const expected = pqc ? k.pqcFpr : k.classicFpr;
    Assert.equal(
      RNP.getSuitableEncryptKeyFprByFpr(k.fpr),
      expected,
      `${k.file}: the key to encrypt to`
    );

    // The same key with a library that doesn't support the post-quantum
    // algorithm: the classic subkey, although it is newer.
    const supports = RNP.supportsPublicKeyAlgorithm;
    RNP.supportsPublicKeyAlgorithm = name =>
      name != k.pqcAlgo && supports.call(RNP, name);
    try {
      Assert.equal(
        RNP.getSuitableEncryptKeyFprByFpr(k.fpr),
        k.classicFpr,
        `${k.file}: the key to encrypt to without ${k.pqcAlgo}`
      );
    } finally {
      RNP.supportsPublicKeyAlgorithm = supports;
    }

    const encryptResult = {};
    const encrypted = await RNP.encryptAndOrSign(
      TEXT,
      cryptArgs({ encrypt: true, to: [`<${k.email}>`] }),
      encryptResult
    );
    Assert.equal(encryptResult.exitCode, 0, `${k.file}: encrypted`);
    const result = await decrypt(encrypted, k.email);
    Assert.equal(result.exitCode, 0, `${k.file}: decrypted`);
    Assert.equal(result.decryptedData, TEXT, `${k.file}: the text`);
    Assert.equal(
      result.encToDetails.myRecipKey.keyId,
      keyIdOf(expected),
      `${k.file}: decrypted with the chosen subkey`
    );

    await OpenPGPTestUtils.removeKeyById("0x" + k.fpr, true);
  }
});

/**
 * Encrypt to a key of Appendix A and to Alice, whose key supports SEIPD
 * version 1 only. RFC 9980, section 11 allows both ML-KEM composites in
 * a v3 PKESK. If the library can't write it, the user gets a message
 * that says why.
 */
add_task(async function testRecipientWithSeipdV1Only() {
  const l10n = new Localization(["messenger/openpgp/openpgp.ftl"], true);

  for (const k of KEYS) {
    if (k.version != 6 || !supported(k)) {
      continue;
    }
    Assert.ok(await importOwnKey(k.file), `${k.file}: should be imported`);

    const encryptResult = {};
    const encrypted = await RNP.encryptAndOrSign(
      TEXT,
      cryptArgs({
        encrypt: true,
        to: [`<${PQC_EMAIL}>`, `<${ALICE_EMAIL}>`],
      }),
      encryptResult
    );

    if (encryptResult.exitCode !== 0) {
      info(`${k.file}: not encrypted: ${encryptResult.errorMsg}`);
      Assert.equal(
        k.subAlgo,
        "ML-KEM-1024+X448",
        `${k.file}: only ML-KEM-1024+X448 may be refused`
      );
      Assert.equal(encrypted, null, `${k.file}: no message`);
      Assert.equal(
        encryptResult.errorMsg,
        l10n.formatValueSync("openpgp-encrypt-pqc-seipdv1-conflict", {
          algorithm: k.subAlgo,
        }),
        `${k.file}: the message says why`
      );
    } else {
      info(`${k.file}: encrypted`);
      const result = await decrypt(encrypted, ALICE_EMAIL);
      Assert.equal(result.exitCode, 0, `${k.file}: decrypted`);
      Assert.equal(result.decryptedData, TEXT, `${k.file}: the text`);
      Assert.equal(
        result.encToDetails.myRecipKey.keyId,
        keyIdOf(k.subFpr),
        `${k.file}: decrypted with the subkey`
      );
      Assert.equal(
        result.encToDetails.allRecipKeys.length,
        2,
        `${k.file}: two recipients`
      );
    }

    await OpenPGPTestUtils.removeKeyById("0x" + k.fpr, true);
  }
});

/**
 * ML-KEM-1024+X448 next to a recipient whose key supports SEIPD version
 * 2: the message is encrypted.
 */
add_task(async function testMlKem1024WithSeipdV2() {
  const k = KEYS.find(key => key.file == "rfc9980-A.4.1-sec.asc");
  const other = CHOICE_KEYS.find(key => key.version == 6);
  if (!supported(k)) {
    info(`${k.file}: the library doesn't support ${k.algo}, ${k.subAlgo}`);
    return;
  }
  Assert.ok(await importOwnKey(k.file), `${k.file}: should be imported`);
  Assert.ok(await importOwnKey(other.file), `${other.file}: imported`);

  const encryptResult = {};
  const encrypted = await RNP.encryptAndOrSign(
    TEXT,
    cryptArgs({
      encrypt: true,
      to: [`<${PQC_EMAIL}>`, `<${other.email}>`],
    }),
    encryptResult
  );
  Assert.equal(encryptResult.exitCode, 0, "encrypted");
  const result = await decrypt(encrypted, other.email);
  Assert.equal(result.exitCode, 0, "decrypted");
  Assert.equal(result.decryptedData, TEXT, "the text");
  Assert.equal(result.encToDetails.allRecipKeys.length, 2, "two recipients");

  await OpenPGPTestUtils.removeKeyById(["0x" + k.fpr, "0x" + other.fpr], true);
});
