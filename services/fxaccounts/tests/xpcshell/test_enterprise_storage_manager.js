/* Any copyright is dedicated to the Public Domain.
 * http://creativecommons.org/publicdomain/zero/1.0/ */

"use strict";

const { EnterpriseStorageManager } = ChromeUtils.importESModule(
  "moz-src:///services/fxaccounts/EnterpriseAccountsStorage.sys.mjs"
);
const { ConsoleClient } = ChromeUtils.importESModule(
  "moz-src:///toolkit/components/enterprise/modules/ConsoleClient.sys.mjs"
);
const {
  FXA_PWDMGR_PLAINTEXT_FIELDS,
  FXA_PWDMGR_REAUTH_ALLOWLIST,
  FXA_PWDMGR_SECURE_FIELDS,
} = ChromeUtils.importESModule(
  "resource://gre/modules/FxAccountsCommon.sys.mjs"
);

function makeAccountData() {
  return {
    uid: "uid",
    email: "someone@example.com",
    verified: true,
    sessionToken: "session-token",
    scopedKeys: { sync: "sync-key" },
  };
}

async function makeStorage(accountData) {
  const sandbox = sinon.createSandbox();
  sandbox.stub(ConsoleClient, "getFxAccountData").resolves(accountData);
  const sm = new EnterpriseStorageManager();
  sm.initialize();
  await sm.getAccountData();
  sandbox.restore();
  return sm;
}

function dropCredentialsUpdate() {
  const updateData = {};
  for (const field of [
    ...FXA_PWDMGR_PLAINTEXT_FIELDS,
    ...FXA_PWDMGR_SECURE_FIELDS,
  ]) {
    if (!FXA_PWDMGR_REAUTH_ALLOWLIST.has(field)) {
      updateData[field] = null;
    }
  }
  return updateData;
}

add_task(async function test_update_known_fields() {
  const sm = await makeStorage(makeAccountData());
  await sm.updateAccountData({
    sessionToken: "new-token",
    keyFetchToken: "kft",
  });
  const data = await sm.getAccountData();
  Assert.equal(data.sessionToken, "new-token");
  Assert.equal(data.keyFetchToken, "kft");
  Assert.equal(data.email, "someone@example.com");
});

add_task(async function test_update_rejects_unknown_field() {
  const sm = await makeStorage(makeAccountData());
  await Assert.rejects(
    sm.updateAccountData({ email: "other@example.com", foo: "bar" }),
    /unexpected field 'foo'/
  );
  const data = await sm.getAccountData();
  Assert.equal(data.email, "someone@example.com", "Update wasn't applied");
  Assert.ok(!("foo" in data));
});

add_task(async function test_update_null_unknown_field() {
  const sm = await makeStorage(makeAccountData());
  await sm.updateAccountData({ foo: null });
  Assert.ok(!("foo" in (await sm.getAccountData())));
});

add_task(async function test_update_rejects_proto_field() {
  const sm = await makeStorage(makeAccountData());
  const update = JSON.parse(
    '{"__proto__": {"sessionToken": "other-token", "scopedKeys": {"sync": "other-key"}}}'
  );
  await Assert.rejects(
    sm.updateAccountData(update),
    /unexpected field '__proto__'/
  );

  await sm.updateAccountData(dropCredentialsUpdate());
  Assert.deepEqual(
    await sm.getAccountData(["sessionToken", "scopedKeys"]),
    { sessionToken: undefined, scopedKeys: undefined },
    "Credentials are dropped"
  );
});

add_task(async function test_drop_credentials() {
  const sm = await makeStorage(makeAccountData());
  await sm.updateAccountData(dropCredentialsUpdate());

  const data = await sm.getAccountData();
  Assert.deepEqual(data, {
    uid: "uid",
    email: "someone@example.com",
    verified: true,
  });
  const selected = await sm.getAccountData(["sessionToken", "scopedKeys"]);
  Assert.equal(selected.sessionToken, undefined);
  Assert.equal(selected.scopedKeys, undefined);
});
