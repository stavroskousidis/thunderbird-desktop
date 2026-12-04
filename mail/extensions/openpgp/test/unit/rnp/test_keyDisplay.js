/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Tests how keys are displayed and compared: fingerprints of v4 and v6
 * keys (RFC 9580, section 5.5.4), the search for a fingerprint in the key
 * manager, key sizes of post-quantum keys (RFC 9980), and the feature
 * flags that Thunderbird accepts in a key.
 */

"use strict";

const { RNP } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/RNP.sys.mjs"
);
const { EnigmailKey } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/key.sys.mjs"
);
const { EnigmailKeyObj } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/keyObj.sys.mjs"
);
const { OpenPGPTestUtils } = ChromeUtils.importESModule(
  "resource://testing-common/mail/OpenPGPTestUtils.sys.mjs"
);

// Alice's v4 key, and the v6 key of RFC 9980, Appendix A.1.1.
const V4_FPR = "EB85BB5FA33A75E15E944E63F231550C4F47E38E";
const V4_FPR_FORMATTED = "EB85 BB5F A33A 75E1 5E94 4E63 F231 550C 4F47 E38E";
const V6_FPR =
  "C789E17D9DBDCA7B3C833A3C063FEB0353F80AD911FE27868FB0645DF803E947";
const V6_FPR_FORMATTED =
  "C789 E17D 9DBD CA7B 3C83 3A3C 063F EB03 " +
  "53F8 0AD9 11FE 2786 8FB0 645D F803 E947";

const POST_QUANTUM = [
  "ML-KEM-768+X25519",
  "ML-KEM-1024+X448",
  "ML-DSA-65+ED25519",
  "ML-DSA-87+ED448",
  "SLH-DSA-SHAKE-128s",
  "SLH-DSA-SHAKE-128f",
  "SLH-DSA-SHAKE-256s",
];

add_setup(async function () {
  do_get_profile();

  await OpenPGPTestUtils.initOpenPGP();
});

add_task(function testFormatFingerprint() {
  Assert.equal(EnigmailKey.formatFpr(V4_FPR), V4_FPR_FORMATTED, "v4");
  Assert.equal(EnigmailKey.formatFpr(V6_FPR), V6_FPR_FORMATTED, "v6");

  const keyObj = new EnigmailKeyObj({ fpr: V6_FPR });
  Assert.equal(keyObj.fprFormatted, V6_FPR_FORMATTED, "v6, fprFormatted");
});

add_task(function testFingerprintFromSearchText() {
  for (const fpr of [V4_FPR, V6_FPR]) {
    const lower = fpr.toLowerCase();
    Assert.equal(
      EnigmailKey.getFingerprintFromSearchText(lower),
      lower,
      `${fpr.length} digits without spaces`
    );
    Assert.equal(
      EnigmailKey.getFingerprintFromSearchText(
        EnigmailKey.formatFpr(fpr).toLowerCase()
      ),
      lower,
      `${fpr.length} digits as formatFpr shows them`
    );
  }

  const v6 = V6_FPR.toLowerCase();
  for (const text of [
    "",
    "alice@openpgp.example",
    v6.substring(0, 16),
    v6.substring(0, 63),
    v6 + "0",
    v6.substring(0, 63) + "g",
    EnigmailKey.formatFpr(V6_FPR).toLowerCase().replace(" ", "  "),
    // Eleven groups: the first 49 characters would be a v4 fingerprint.
    EnigmailKey.formatFpr(V6_FPR).toLowerCase().substring(0, 54),
  ]) {
    Assert.equal(
      EnigmailKey.getFingerprintFromSearchText(text),
      null,
      `not a fingerprint: "${text}"`
    );
  }
});

add_task(function testDisplayKeySize() {
  for (const algo of POST_QUANTUM) {
    Assert.ok(EnigmailKey.isPostQuantumAlgorithm(algo), algo);
    Assert.equal(EnigmailKey.getDisplayKeySize(algo, 15872), "", algo);
  }
  for (const [algo, size] of [
    ["RSA", 3072],
    ["EDDSA", 256],
    ["ECDH", 256],
    ["ED25519", 256],
    ["X25519", 256],
    ["ED448", 456],
    ["X448", 448],
    ["unknown", 0],
  ]) {
    Assert.ok(!EnigmailKey.isPostQuantumAlgorithm(algo), algo);
    Assert.equal(EnigmailKey.getDisplayKeySize(algo, size), size, algo);
  }
});

add_task(function testVirtualKeySize() {
  // Sizes as the library reports them (W2a of the RFC 9980 work: eight
  // times the length of the public key for the post-quantum keys).
  const size = (algoSym, keySize) =>
    new EnigmailKeyObj({ algoSym, keySize }).getVirtualKeySize();

  const strongestClassic = Math.max(
    size("RSA", 16384),
    size("EDDSA", 256),
    size("ECDSA", 521),
    size("ED25519", 256),
    size("ED448", 456)
  );
  Assert.equal(size("RSA", 4096), 4096, "RSA unchanged");
  Assert.equal(size("EDDSA", 256), 8192, "EDDSA unchanged");
  Assert.equal(size("ECDSA", 256), 2048, "ECDSA unchanged");
  Assert.equal(size("DSA", 2048), 1024, "DSA unchanged");
  Assert.equal(size("ED25519", 256), size("EDDSA", 256), "Ed25519");

  const lower = [
    size("ML-DSA-65+ED25519", 15872),
    size("SLH-DSA-SHAKE-128s", 256),
    size("SLH-DSA-SHAKE-128f", 256),
  ];
  const higher = [
    size("ML-DSA-87+ED448", 21192),
    size("SLH-DSA-SHAKE-256s", 512),
  ];
  for (const v of lower) {
    Assert.greater(v, strongestClassic, "post-quantum above classic");
    for (const w of higher) {
      Assert.greater(w, v, "higher security level above the lower one");
    }
  }
  Assert.greater(
    size("ML-KEM-1024+X448", 12992),
    size("ML-KEM-768+X25519", 9728),
    "ML-KEM"
  );
});

// Feature flags, RFC 9580, section 5.2.3.32, Table 11: 0x01 v1 SEIPD,
// 0x02 and 0x04 reserved (once AEAD and v5 in drafts), 0x08 v2 SEIPD.
const FEATURE_SEIPDV1 = 0x01;
const FEATURE_RESERVED_02 = 0x02;
const FEATURE_RESERVED_04 = 0x04;
const FEATURE_SEIPDV2 = 0x08;

add_task(function testSupportedFeatureFlags() {
  const flags = RNP.getSupportedFeatureFlags();
  const x25519 = RNP.supportsPublicKeyAlgorithm("X25519");
  info(`X25519 supported: ${x25519}, flags: ${flags}`);

  Assert.ok(flags & FEATURE_SEIPDV1, "v1 SEIPD is supported");
  Assert.equal(
    !!(flags & FEATURE_SEIPDV2),
    x25519,
    "v2 SEIPD is supported if the library implements RFC 9580"
  );
  Assert.ok(!(flags & FEATURE_RESERVED_02), "not 0x02");
  Assert.ok(!(flags & FEATURE_RESERVED_04), "not 0x04");

  const seipdv2Key = new EnigmailKeyObj({
    features: FEATURE_SEIPDV1 | FEATURE_SEIPDV2,
  });
  Assert.equal(
    RNP.keyObjHasUnsupportedFeatures(seipdv2Key),
    !x25519,
    "a key advertising v1 and v2 SEIPD"
  );
  const aeadKey = new EnigmailKeyObj({
    features: FEATURE_SEIPDV1 | FEATURE_RESERVED_02,
  });
  Assert.ok(
    RNP.keyObjHasUnsupportedFeatures(aeadKey),
    "a key advertising the reserved flag 0x02"
  );
});
