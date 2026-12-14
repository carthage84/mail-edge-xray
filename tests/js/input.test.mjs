import test from "node:test";
import assert from "node:assert/strict";
import { sanitizeDomainInput } from "../../static/js/input.js";

test("sanitizeDomainInput strips schemes, userinfo, paths, queries, fragments, and ports", () => {
  assert.equal(sanitizeDomainInput("https://stripe.com/docs"), "stripe.com");
  assert.equal(
    sanitizeDomainInput("  HTTPS://user:pass@Stripe.COM:8443/a/b?q=1#top  "),
    "stripe.com"
  );
  assert.equal(sanitizeDomainInput("http://ecfibreglasssupplies.co.uk/shop"), "ecfibreglasssupplies.co.uk");
  assert.equal(sanitizeDomainInput("stripe.com/docs?x=1#hash"), "stripe.com");
  assert.equal(sanitizeDomainInput("example.com:443"), "example.com");
  assert.equal(sanitizeDomainInput("user@example.com/foo"), "example.com");
  assert.equal(sanitizeDomainInput("  BadTrip.Software.  "), "badtrip.software");
  assert.equal(sanitizeDomainInput("news.ycombinator.com"), "news.ycombinator.com");
  assert.equal(sanitizeDomainInput("http://127.0.0.1/"), "127.0.0.1");
  assert.equal(sanitizeDomainInput("[::1]"), "[::1]");
  assert.equal(sanitizeDomainInput("   "), "");
  assert.equal(sanitizeDomainInput(null), "");
});
