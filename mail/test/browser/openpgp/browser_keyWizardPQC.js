/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * Tests the post-quantum key types of the key wizard (RFC 9980): when the
 * key type "Post-quantum" is offered, the list of algorithms, the fields
 * that depend on the key type, and that the selected algorithms are the
 * ones generated.
 */

"use strict";

const {
  click_account_tree_row,
  get_account_tree_row,
  promise_account_tree_load,
} = ChromeUtils.importESModule(
  "resource://testing-common/mail/AccountManagerHelpers.sys.mjs"
);
var { open_content_tab_with_url } = ChromeUtils.importESModule(
  "resource://testing-common/mail/ContentTabHelpers.sys.mjs"
);
const { wait_for_frame_load } = ChromeUtils.importESModule(
  "resource://testing-common/mail/WindowHelpers.sys.mjs"
);
const { MailServices } = ChromeUtils.importESModule(
  "resource:///modules/MailServices.sys.mjs"
);
const { OpenPGPTestUtils } = ChromeUtils.importESModule(
  "resource://testing-common/mail/OpenPGPTestUtils.sys.mjs"
);
const { RNP } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/RNP.sys.mjs"
);
const { EnigmailKeyRing } = ChromeUtils.importESModule(
  "chrome://openpgp/content/modules/keyRing.sys.mjs"
);

const PQC_ROWS = [
  "pqcAlgorithmsLabel",
  "pqcAlgorithmsBox",
  "pqcAlgorithmsSpacer",
];

var gAccount;
var gIdentity;
var gTab;
var tabDocument;
var tabWindow;

add_setup(async function () {
  gAccount = MailServices.accounts.createAccount();
  gAccount.incomingServer = MailServices.accounts.createIncomingServer(
    "carol",
    "openpgp.example",
    "pop3"
  );
  gIdentity = MailServices.accounts.createIdentity();
  gIdentity.email = "carol@openpgp.example";
  gIdentity.fullName = "Carol";
  gAccount.addIdentity(gIdentity);

  gTab = await open_content_tab_with_url("about:accountsettings");
  await promise_account_tree_load(gTab);

  // Open the End-to-End Encryption page.
  const accountRow = get_account_tree_row(gAccount.key, "am-e2e.xhtml", gTab);
  await click_account_tree_row(gTab, accountRow);

  const iframe =
    gTab.browser.contentWindow.document.getElementById("contentFrame");
  tabDocument = iframe.contentDocument;
  tabWindow = iframe.contentDocument.documentGlobal;
});

registerCleanupFunction(async function () {
  document.getElementById("tabmail").closeTab(gTab);
  gTab = null;
  tabDocument = null;
  tabWindow = null;

  MailServices.accounts.removeAccount(gAccount, true);
  gAccount = null;
});

/**
 * Open the key wizard from the "Add Key" button and show the section that
 * creates a key.
 *
 * @returns {Promise<Window>} the wizard's window.
 */
async function openCreateSection() {
  const button = tabDocument.getElementById("addOpenPgpButton");
  EventUtils.synthesizeMouseAtCenter(button, {}, tabWindow);

  const wizard = await wait_for_frame_load(
    gTab.browser.contentWindow.gSubDialog._topDialog._frame,
    "chrome://openpgp/content/ui/keyWizard.xhtml"
  );
  const keyGenView = wizard.document.getElementById("wizardCreateKey");

  // The first option, creating a key, is selected.
  wizard.document.querySelector("dialog").acceptDialog();
  await TestUtils.waitForCondition(
    () => wizard.getComputedStyle(keyGenView).opacity == 1,
    "Timeout waiting for the #wizardCreateKey to appear"
  );
  return wizard;
}

/**
 * Select an item of a menulist as a user does.
 *
 * @param {Window} wizard - The wizard's window.
 * @param {string} listId - The ID of the menulist.
 * @param {string} value - The value of the item to select.
 */
async function selectItem(wizard, listId, value) {
  const list = wizard.document.getElementById(listId);
  EventUtils.synthesizeMouseAtCenter(list, {}, wizard);
  await BrowserTestUtils.waitForPopupEvent(list.menupopup, "shown");
  list.menupopup.activateItem(
    list.menupopup.querySelector(`menuitem[value="${value}"]`)
  );
  await BrowserTestUtils.waitForPopupEvent(list.menupopup, "hidden");
  Assert.equal(list.value, value, `${listId}: ${value} is selected`);
}

/**
 * Check the fields that depend on the key type.
 *
 * @param {Window} wizard - The wizard's window.
 * @param {string} keyType - The selected key type.
 */
function checkKeyTypeFields(wizard, keyType) {
  const doc = wizard.document;
  Assert.equal(
    doc.getElementById("keySize").disabled,
    keyType != "RSA",
    `${keyType}: the key size is enabled for RSA only`
  );
  for (const id of PQC_ROWS) {
    Assert.equal(
      doc.getElementById(id).hidden,
      keyType != "PQC",
      `${keyType}: #${id} is shown for post-quantum keys only`
    );
  }
}

/**
 * Run a function while RNP.getGeneratablePQCKeyTypes() returns the given
 * key types.
 *
 * @param {object[]} types - The key types.
 * @param {Function} func - The function to run.
 */
async function withKeyTypes(types, func) {
  const original = RNP.getGeneratablePQCKeyTypes;
  RNP.getGeneratablePQCKeyTypes = () => types.map(t => ({ ...t }));
  try {
    await func();
  } finally {
    RNP.getGeneratablePQCKeyTypes = original;
  }
}

/**
 * If the library can generate no post-quantum key type, the key type isn't
 * offered.
 */
add_task(async function pqc_not_offered() {
  await withKeyTypes([], async () => {
    const wizard = await openCreateSection();
    const doc = wizard.document;
    try {
      Assert.ok(
        doc.getElementById("keyType_pqc").hidden,
        "the key type Post-quantum is hidden"
      );
      Assert.equal(
        doc.getElementById("pqcAlgorithmsPopup").childElementCount,
        0,
        "no algorithms are listed"
      );
      checkKeyTypeFields(wizard, "RSA");
    } finally {
      doc.querySelector("dialog").cancelDialog();
    }
  });
});

/**
 * The key types the library can generate are listed in its order, the
 * first selected, and the fields follow the selected key type.
 */
add_task(async function pqc_controls() {
  const types = [
    { primary: "ML-DSA-65+ED25519", subkey: "ML-KEM-768+X25519" },
    { primary: "SLH-DSA-SHAKE-128f", subkey: "ML-KEM-768+X25519" },
  ];
  await withKeyTypes(types, async () => {
    const wizard = await openCreateSection();
    const doc = wizard.document;
    try {
      Assert.ok(
        !doc.getElementById("keyType_pqc").hidden,
        "the key type Post-quantum is offered"
      );
      Assert.equal(
        doc.getElementById("keyType").value,
        "RSA",
        "RSA stays the default key type"
      );
      checkKeyTypeFields(wizard, "RSA");

      const items = [
        ...doc
          .getElementById("pqcAlgorithmsPopup")
          .querySelectorAll("menuitem"),
      ];
      Assert.deepEqual(
        items.map(i => i.value),
        types.map(t => t.primary),
        "the algorithms are listed in the library's order"
      );
      const labels = [
        "ML-DSA-65+Ed25519 and ML-KEM-768+X25519 (default)",
        "SLH-DSA-SHAKE-128f and ML-KEM-768+X25519",
      ];
      await TestUtils.waitForCondition(
        () => items.every((item, i) => item.label == labels[i]),
        `Timeout waiting for the labels ${labels.join("; ")}, got ${items
          .map(i => i.label)
          .join("; ")}`
      );
      Assert.equal(
        doc.getElementById("pqcAlgorithms").value,
        types[0].primary,
        "the default algorithms are selected"
      );

      await selectItem(wizard, "keyType", "PQC");
      checkKeyTypeFields(wizard, "PQC");
      await selectItem(wizard, "keyType", "ECC");
      checkKeyTypeFields(wizard, "ECC");
      await selectItem(wizard, "keyType", "PQC");
      checkKeyTypeFields(wizard, "PQC");
      await selectItem(wizard, "keyType", "RSA");
      checkKeyTypeFields(wizard, "RSA");
    } finally {
      doc.querySelector("dialog").cancelDialog();
    }
  });
});

/**
 * Generating with algorithms that are not the default generates a key of
 * those algorithms. Runs if the library can generate at least two key
 * types.
 */
add_task(async function generate_non_default_pqc_key() {
  // Post-quantum keys take longer to generate than ECC keys.
  requestLongerTimeout(2);

  const types = RNP.getGeneratablePQCKeyTypes();
  if (types.length < 2) {
    Assert.ok(
      true,
      `the library can generate ${types.length} post-quantum key types`
    );
    return;
  }
  // ML-DSA is fast to generate; SLH-DSA is not.
  const type =
    types.slice(1).find(t => t.primary.startsWith("ML-DSA")) || types[1];
  info(`generating ${type.primary} with ${type.subkey}`);

  const wizard = await openCreateSection();
  const doc = wizard.document;
  const dialog = doc.querySelector("dialog");

  await selectItem(wizard, "keyType", "PQC");
  await selectItem(wizard, "pqcAlgorithms", type.primary);
  EventUtils.synthesizeMouseAtCenter(
    doc.getElementById("keygenDoesNotExpire"),
    {},
    wizard
  );

  const wizardOverlay = doc.getElementById("wizardOverlay");
  dialog.acceptDialog();
  await TestUtils.waitForCondition(
    () => wizard.getComputedStyle(wizardOverlay).opacity == 1,
    "Timeout waiting for the #wizardOverlay to appear"
  );

  const frameWinUnload = BrowserTestUtils.waitForEvent(
    gTab.browser.contentWindow.gSubDialog._topDialog._frame.contentWindow,
    "unload",
    true
  );
  EventUtils.synthesizeMouseAtCenter(
    doc.getElementById("openPgpKeygenConfirmButton"),
    {},
    wizard
  );
  info("Waiting for subdialog unload");
  await frameWinUnload;

  await TestUtils.waitForCondition(
    () => gIdentity.getUnicharAttribute("openpgp_key_id"),
    "Timeout waiting for the newly generated key to be set"
  );
  const keyId = gIdentity.getUnicharAttribute("openpgp_key_id");

  EnigmailKeyRing.clearCache();
  const keyObj = EnigmailKeyRing.getKeyById(keyId);
  Assert.ok(keyObj, "the generated key is in the keyring");
  Assert.equal(keyObj.version, 6, "a v6 key");
  Assert.equal(keyObj.algoSym, type.primary, "the selected primary algorithm");
  Assert.deepEqual(
    keyObj.subKeys.map(s => s.algoSym),
    [type.subkey],
    "one subkey, of the selected encryption algorithm"
  );
  Assert.equal(keyObj.expiryTime, 0, "the key does not expire");

  await OpenPGPTestUtils.removeKeyById(keyId, true);
});
