/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Tests how the key details dialog and the key manager show and find a
 * v6 post-quantum key (RFC 9980, Appendix A.3: ML-DSA-65+Ed25519 with an
 * ML-KEM-768+X25519 subkey), next to Alice's v4 EdDSA key. A library
 * without support for the algorithm refuses the v6 key on import.
 */

"use strict";

const { OpenPGPTestUtils } = ChromeUtils.importESModule(
  "resource://testing-common/mail/OpenPGPTestUtils.sys.mjs"
);
const { EnigmailWindows } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/windows.sys.mjs"
);
const { RNP } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/RNP.sys.mjs"
);
const { EnigmailKeyRing } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/keyRing.sys.mjs"
);

const KEY_DETAILS_URL = "chrome://openpgp/content/ui/keyDetailsDlg.xhtml";
const KEY_MANAGER_URL = "chrome://openpgp/content/ui/enigmailKeyManager.xhtml";

const PQ_FPR =
  "A3E2E14B6A493FF930FB27321F125E9A6880338BE9FB7DA3AE065EA65793242F";
const PQ_FPR_FORMATTED =
  "A3E2 E14B 6A49 3FF9 30FB 2732 1F12 5E9A " +
  "6880 338B E9FB 7DA3 AE06 5EA6 5793 242F";
const PQ_KEY_ID = "0xA3E2E14B6A493FF9";

const ALICE_FPR = "EB85BB5FA33A75E15E944E63F231550C4F47E38E";
const ALICE_FPR_FORMATTED = "EB85 BB5F A33A 75E1 5E94 4E63 F231 550C 4F47 E38E";
const ALICE_KEY_ID = "0xF231550C4F47E38E";

let pqSupported;

function keyFile(name) {
  return new FileUtils.File(getTestFilePath(`data/keys/${name}`));
}

add_setup(async function () {
  pqSupported = RNP.supportsPublicKeyAlgorithm("ML-DSA-65+ED25519");
  info(`ML-DSA-65+ED25519 supported: ${pqSupported}`);

  await OpenPGPTestUtils.importPrivateKey(
    window,
    keyFile("alice@openpgp.example-0xf231550c4f47e38e-secret.asc")
  );
  if (pqSupported) {
    await OpenPGPTestUtils.importPrivateKey(
      window,
      keyFile("rfc9980-A.3.1-sec.asc")
    );
  } else {
    await Assert.rejects(
      OpenPGPTestUtils.importPrivateKey(
        window,
        keyFile("rfc9980-A.3.1-sec.asc")
      ),
      /importSecKeyBlockImpl\(\) failed/,
      "the v6 key should be refused by a library that does not support it"
    );
  }

  registerCleanupFunction(async () => {
    await OpenPGPTestUtils.removeKeyById(ALICE_KEY_ID, true);
    if (pqSupported) {
      await OpenPGPTestUtils.removeKeyById(PQ_KEY_ID, true);
    }
  });
});

/**
 * Open the key details dialog for a key, wait until it shows the key's
 * subkeys, and pass the dialog to the given function.
 *
 * @param {string} keyId - The key's ID.
 * @param {integer} rows - The number of rows of the subkey list.
 * @param {function(Window):Promise} checks - Receives the dialog window.
 */
async function withKeyDetails(keyId, rows, checks) {
  const dialogPromise = BrowserTestUtils.promiseAlertDialog(
    null,
    KEY_DETAILS_URL,
    {
      async callback(dialogWindow) {
        await TestUtils.waitForCondition(
          () =>
            dialogWindow.document.getElementById("subkeyList").view?.rowCount ==
            rows,
          "the subkey list should be shown"
        );
        await checks(dialogWindow);
        dialogWindow.close();
      },
    }
  );
  await EnigmailWindows.openKeyDetails(window, keyId, false);
  await dialogPromise;
}

/**
 * The texts of a cell column of the key details' subkey list.
 *
 * @param {Window} dialogWindow - The key details dialog.
 * @param {string} columnId - The column.
 * @returns {string[]} the text of each row.
 */
function subkeyColumn(dialogWindow, columnId) {
  const tree = dialogWindow.document.getElementById("subkeyList");
  const column = tree.columns.getNamedColumn(columnId);
  const texts = [];
  for (let row = 0; row < tree.view.rowCount; row++) {
    texts.push(String(tree.view.getCellText(row, column)));
  }
  return texts;
}

add_task(async function testKeyDetailsPostQuantumKey() {
  if (!pqSupported) {
    Assert.ok(
      !EnigmailKeyRing.getKeyById("0x" + PQ_FPR),
      "the v6 key should not be in the keyring"
    );
    return;
  }

  await withKeyDetails(PQ_KEY_ID, 2, async dialogWindow => {
    Assert.equal(
      dialogWindow.document.getElementById("fingerprint").value,
      PQ_FPR_FORMATTED,
      "all 64 digits of the fingerprint should be shown"
    );
    Assert.deepEqual(
      subkeyColumn(dialogWindow, "algoCol"),
      ["ML-DSA-65+ED25519", "ML-KEM-768+X25519"],
      "algorithms"
    );
    Assert.deepEqual(
      subkeyColumn(dialogWindow, "sizeCol"),
      ["", ""],
      "post-quantum keys should be shown without a size"
    );
    Assert.deepEqual(
      subkeyColumn(dialogWindow, "versionCol"),
      ["6", "6"],
      "versions"
    );
  });
});

add_task(async function testKeyDetailsClassicKey() {
  // The size as the library lists it (RNP and the Octopus differ for
  // EdDSA keys: 255 and 256).
  const alice = EnigmailKeyRing.getKeyById(ALICE_KEY_ID);
  const sizes = [alice.keySize, alice.subKeys[0].keySize].map(String);
  Assert.ok(
    sizes.every(size => size > 0),
    "the library reports sizes"
  );

  await withKeyDetails(ALICE_KEY_ID, 2, async dialogWindow => {
    Assert.equal(
      dialogWindow.document.getElementById("fingerprint").value,
      ALICE_FPR_FORMATTED,
      "v4 fingerprint"
    );
    Assert.deepEqual(
      subkeyColumn(dialogWindow, "algoCol"),
      ["EDDSA", "ECDH"],
      "algorithms"
    );
    Assert.deepEqual(
      subkeyColumn(dialogWindow, "sizeCol"),
      sizes,
      "classic keys should be shown with their size"
    );
  });
});

/**
 * Open the key manager, search for a text as typed into its search
 * field, and return the fingerprints of the keys it shows.
 *
 * @param {string[]} searches - The search texts.
 * @returns {Promise<string[][]>} the fingerprints shown for each search.
 */
async function searchInKeyManager(searches) {
  const winPromise = BrowserTestUtils.domWindowOpenedAndLoaded(
    undefined,
    w => w.document.documentURI == KEY_MANAGER_URL
  );
  window.openDialog(KEY_MANAGER_URL, "", "dialog,centerscreen,resizable", {});
  const win = await winPromise;
  await TestUtils.waitForCondition(
    () =>
      win.gKeyList?.length >= (pqSupported ? 2 : 1) &&
      win.gKeyListView.rowCount > 0,
    "the key manager should list the keys"
  );

  const results = [];
  for (const text of searches) {
    win.document.getElementById("filterKey").value = text;
    win.gKeyListView.applyFilter(0);
    const shown = new Set();
    for (let row = 0; row < win.gKeyListView.rowCount; row++) {
      shown.add(win.gKeyList[win.gKeyListView.getFilteredRow(row).keyNum].fpr);
    }
    results.push([...shown].sort());
  }

  const closed = BrowserTestUtils.domWindowClosed(win);
  win.close();
  await closed;
  return results;
}

add_task(async function testKeyManagerSearchByFingerprint() {
  const searches = [
    ALICE_FPR_FORMATTED,
    ALICE_FPR.toLowerCase(),
    ` ${ALICE_FPR_FORMATTED.toLowerCase()} `,
  ];
  const expected = [[ALICE_FPR], [ALICE_FPR], [ALICE_FPR]];
  if (pqSupported) {
    searches.push(
      PQ_FPR_FORMATTED,
      PQ_FPR_FORMATTED.toLowerCase(),
      "0x" + PQ_FPR,
      // The first 49 characters are a formatted v4 fingerprint that no
      // key has.
      PQ_FPR_FORMATTED.substring(0, 49)
    );
    expected.push([PQ_FPR], [PQ_FPR], [PQ_FPR], []);
  }

  Assert.deepEqual(
    await searchInKeyManager(searches),
    expected,
    "each search should show exactly the expected keys"
  );
});
