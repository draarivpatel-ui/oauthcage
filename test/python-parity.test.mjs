import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as esm from "../src/index.mjs";

const cjs = createRequire(import.meta.url)("../cjs/index.cjs");

function codes(result) {
  return result.findings.map((finding) => finding.code);
}

function callbackInput(u) {
  const state = u.generateState();
  return {
    query: "code=abcdefghijklmnop1234&state=" + encodeURIComponent(state) + "&iss=" + encodeURIComponent("https://issuer.example.com"),
    options: { expectedState: state, expectedIssuer: "https://issuer.example.com" },
  };
}

for (const [format, u] of [["esm", esm], ["cjs", cjs]]) {
  test(`${format}: special-purpose endpoint ranges are refused`, () => {
    for (const host of [
      "168.63.129.16",
      "192.31.196.1",
      "192.52.193.1",
      "192.88.99.1",
      "192.175.48.1",
      "[3fff::1]",
      "[3fff:fff::1]",
      "[2620:4f:8000::1]",
    ]) {
      const result = u.auditEndpointUrl("https://" + host + "/token");
      assert.equal(result.ok, false, host);
      assert.ok(codes(result).includes("OAUTHCAGE_ENDPOINT_IP_NOT_PUBLIC"), host + " " + JSON.stringify(result.findings));
    }
    assert.ok(codes(u.auditEndpointUrl("https://168.63.129.16/token")).includes("OAUTHCAGE_ENDPOINT_METADATA_DENIED"));
  });

  test(`${format}: neighboring public endpoint addresses stay accepted`, () => {
    for (const host of [
      "168.63.129.17",
      "192.31.197.1",
      "192.52.194.1",
      "192.88.98.255",
      "192.88.100.1",
      "192.175.49.1",
      "[3ffe::1]",
      "[3fff:1000::1]",
      "[2620:4f:7fff::1]",
      "[2620:4f:8001::1]",
      "[2606:4700::1]",
    ]) {
      const result = u.auditEndpointUrl("https://" + host + "/token");
      assert.equal(result.ok, true, host + " " + JSON.stringify(result.findings));
    }
  });

  test(`${format}: encoded Referer secret names are found through nested decoding`, () => {
    const { query, options } = callbackInput(u);
    for (const secretQuery of [
      "%zz&code=x",
      "a=100%&%2561ccess_token=x",
      "a=1&a=2&id_token=x",
      "%2561CCESS_TOKEN=x",
      "x%2526access_token%253Dx",
    ]) {
      for (const separator of ["?", "#"]) {
        const result = u.auditCallback("?" + query, {
          ...options,
          referer: "https://client.example/" + separator + secretQuery,
        });
        assert.ok(
          codes(result).includes("OAUTHCAGE_SECRET_IN_REFERER"),
          separator + secretQuery + " gave " + JSON.stringify(result.findings),
        );
      }
    }
  });

  test(`${format}: harmless malformed Referer parameters do not become secrets`, () => {
    const { query, options } = callbackInput(u);
    for (const harmless of ["q=a%00b", "q=100%", "a=1&a=2", "&q=1", "q=%ff", "constructor=1"]) {
      const result = u.auditCallback("?" + query, {
        ...options,
        referer: "https://client.example/?" + harmless,
      });
      assert.equal(result.ok, true, harmless + " gave " + JSON.stringify(result.findings));
    }
  });
}
