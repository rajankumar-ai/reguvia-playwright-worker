import express from "express";
import { chromium } from "playwright";

const app = express();
app.use(express.json({ limit: "1mb" }));

const PORT = Number(process.env.PORT || 8787);
const WORKER_SECRET = process.env.PLAYWRIGHT_WORKER_SECRET || "";
const DEFAULT_TIMEOUT_MS = Number(process.env.MAX_TIMEOUT_MS || 25000);

function isPrivateOrLocalHost(hostname) {
  const h = hostname.toLowerCase();
  if (
    h === "localhost" ||
    h === "127.0.0.1" ||
    h === "::1" ||
    h.endsWith(".local") ||
    h.endsWith(".internal")
  ) {
    return true;
  }
  if (/^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[0-1])\./.test(h)) {
    return true;
  }
  return false;
}

function classifyFailure(message = "", httpStatus = 0, htmlSnippet = "") {
  const text = `${message} ${htmlSnippet}`.toLowerCase();
  if (
    httpStatus === 403 ||
    httpStatus === 429 ||
    text.includes("akamai") ||
    text.includes("cloudflare") ||
    text.includes("cf-mitigation") ||
    text.includes("captcha") ||
    text.includes("access denied") ||
    text.includes("bot protection") ||
    text.includes("datadome") ||
    text.includes("perimeterx")
  ) {
    return "blocked_by_waf";
  }
  if (text.includes("timeout") || text.includes("err_timed_out")) {
    return "timeout";
  }
  if (text.includes("name_not_resolved") || text.includes("enotfound")) {
    return "dns_error";
  }
  return "browser_error";
}

app.get("/health", (_req, res) => {
  res.json({ ok: true, service: "reguvia-playwright-worker" });
});

app.post("/proof", async (req, res) => {
  const auth = req.headers.authorization || "";
  if (!WORKER_SECRET || auth !== `Bearer ${WORKER_SECRET}`) {
    return res.status(401).json({ status: "unauthorized", error: "Invalid worker token" });
  }

  const { url, timeoutMs } = req.body || {};
  let parsedUrl;
  try {
    parsedUrl = new URL(String(url || ""));
  } catch {
    return res.status(400).json({ status: "invalid_url", error: "Valid URL required" });
  }

  if (!["http:", "https:"].includes(parsedUrl.protocol)) {
    return res.status(400).json({ status: "invalid_url", error: "Only http/https allowed" });
  }

  if (isPrivateOrLocalHost(parsedUrl.hostname)) {
    return res.status(400).json({ status: "blocked_target", error: "Private/local hosts not allowed" });
  }

  const effectiveTimeout = Math.min(Math.max(Number(timeoutMs) || DEFAULT_TIMEOUT_MS, 5000), 45000);
  const startedAt = Date.now();

  let browser;
  try {
    browser = await chromium.launch({
      headless: true,
      args: [
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-dev-shm-usage",
        "--disable-blink-features=AutomationControlled",
      ],
    });

    const context = await browser.newContext({
      viewport: { width: 1366, height: 768 },
      locale: "en-GB",
      userAgent:
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    });

    const page = await context.newPage();
    page.setDefaultTimeout(effectiveTimeout);

    const thirdPartyDomains = new Set();
    const failedRequests = [];

    page.on("request", (request) => {
      try {
        const reqHost = new URL(request.url()).hostname;
        if (reqHost && reqHost !== parsedUrl.hostname) {
          thirdPartyDomains.add(reqHost);
        }
      } catch {}
    });

    page.on("requestfailed", (request) => {
      failedRequests.push({
        url: request.url(),
        reason: request.failure()?.errorText || "failed",
      });
    });

    const response = await page.goto(parsedUrl.toString(), {
      waitUntil: "domcontentloaded",
      timeout: effectiveTimeout,
    });

    await page.waitForLoadState("networkidle", { timeout: 6000 }).catch(() => {});
    await page.waitForTimeout(2000);

    const httpStatus = response ? response.status() : 0;
    const responseHeaders = response ? await response.allHeaders() : {};
    const finalUrl = page.url();
    const html = await page.content().catch(() => "");
    const cookies = await context.cookies();

    const domAudit = await page.evaluate(() => {
      const forms = Array.from(document.querySelectorAll("form")).map((f) => {
        const hasCheckbox = Boolean(f.querySelector('input[type="checkbox"]'));
        const text = (f.innerText || "").toLowerCase();
        const hasPrivacyLink =
          text.includes("privacy") || text.includes("gdpr") || text.includes("cookie");
        return { hasCheckbox, hasPrivacyLink };
      });

      const footerText = (document.querySelector("footer")?.innerText || "").toLowerCase();
      const bodyText = (document.body?.innerText || "").toLowerCase();

      return {
        title: document.title || "",
        formCount: forms.length,
        highRiskForms: forms.filter((f) => !f.hasCheckbox && !f.hasPrivacyLink).length,
        hasPrivacyLink: footerText.includes("privacy") || bodyText.includes("privacy policy"),
        hasCookieLink: footerText.includes("cookie") || bodyText.includes("cookie policy"),
        hasAiNotice: footerText.includes("ai") || footerText.includes("transparency"),
      };
    });

    const proofStatus = classifyFailure("", httpStatus, html.slice(0, 4000));
    const screenshotBuffer = await page.screenshot({
      fullPage: false,
      type: "jpeg",
      quality: 65,
    });

    const requiredHeaders = [
      "content-security-policy",
      "x-frame-options",
      "referrer-policy",
      "permissions-policy",
      "strict-transport-security",
    ];
    const presentHeaderKeys = new Set(Object.keys(responseHeaders).map((k) => k.toLowerCase()));
    const missingHeaders = requiredHeaders.filter((h) => !presentHeaderKeys.has(h));

    return res.status(200).json({
      status: proofStatus === "blocked_by_waf" ? "blocked_by_waf" : "verified",
      reason: proofStatus === "blocked_by_waf" ? "WAF / bot challenge detected" : null,
      requestedUrl: parsedUrl.toString(),
      finalUrl,
      httpStatus,
      durationMs: Date.now() - startedAt,
      missingHeaders,
      headers: responseHeaders,
      cookiesCount: cookies.length,
      cookies: cookies.slice(0, 50).map((c) => ({
        name: c.name,
        domain: c.domain,
        httpOnly: c.httpOnly,
        secure: c.secure,
        sameSite: c.sameSite,
      })),
      thirdPartyDomains: Array.from(thirdPartyDomains).slice(0, 75),
      failedRequestsCount: failedRequests.length,
      domAudit,
      screenshotBase64: screenshotBuffer.toString("base64"),
      capturedAt: new Date().toISOString(),
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown Playwright error";
    const statusCode = classifyFailure(message, 0, "");
    return res.status(502).json({
      status: statusCode,
      reason: message,
      durationMs: Date.now() - startedAt,
      capturedAt: new Date().toISOString(),
    });
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
  }
});

app.listen(PORT, () => {
  console.log(`Reguvia Playwright Worker running on port ${PORT}`);
});