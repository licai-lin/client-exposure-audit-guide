# Client Exposure Audit Guide

This guide helps developers and testers perform a basic browser-side security check for accidentally exposed values such as environment variables, API secrets, tokens, private config, or sensitive keys.

Use this only on applications you own, develop, or are authorized to test.

## What This Checks

The script checks client-visible areas:

- `window` global variables
- Framework globals such as `__NEXT_DATA__`, `__NUXT__`, and `__APP_CONFIG__`
- `localStorage`
- `sessionStorage`
- Readable cookies
- Loaded script URLs
- Inline scripts
- Common accidentally public files such as `/.env`, `/config.json`, and `/env.js`

This is a useful developer smoke test, but it is not a full web application penetration test. It does not fully test authentication, authorization, API access control, injection issues, server configuration, business logic, or infrastructure security.

## How To Run

1. Open the web application in Chrome.
2. Open DevTools.
3. Go to the Console tab.
4. Paste the full script below.
5. Press Enter.
6. Review all `HIGH?` and `REVIEW` results.

## Client Exposure Audit Script

```js
(async () => {
  const KEYWORD_PATTERN =
    /env|config|token|secret|api[_-]?key|apikey|credential|auth|password|passwd|pwd|jwt|bearer|session|private|database|db_url|stripe|supabase|firebase|aws|openai|smtp|github/i;

  const HIGH_RISK_PATTERN =
    /DATABASE_URL|JWT_SECRET|SESSION_SECRET|STRIPE_SECRET|AWS_SECRET_ACCESS_KEY|SUPABASE_SERVICE_ROLE|OPENAI_API_KEY|PRIVATE_KEY|SMTP_PASSWORD|GITHUB_TOKEN|sk_live_|sk_test_|AKIA[0-9A-Z]{16}/i;

  const results = [];

  const safeStringify = (value, maxLength = 3000) => {
    try {
      if (value === window) return '[window]';
      if (value === document) return '[document]';
      if (value instanceof Element) return `[DOM Element: ${value.tagName}]`;
      if (typeof value === 'function') return `[Function: ${value.name || 'anonymous'}]`;

      const seen = new WeakSet();

      const text = JSON.stringify(
        value,
        (key, val) => {
          if (typeof val === 'function') return `[Function: ${val.name || 'anonymous'}]`;
          if (val instanceof Element) return `[DOM Element: ${val.tagName}]`;
          if (typeof val === 'object' && val !== null) {
            if (seen.has(val)) return '[Circular]';
            seen.add(val);
          }
          return val;
        },
        2
      );

      const output = text || String(value);
      return output.length > maxLength
        ? output.slice(0, maxLength) + '... [truncated]'
        : output;
    } catch {
      try {
        return String(value);
      } catch {
        return '[Unserializable value]';
      }
    }
  };

  const addResult = ({ area, key, value, location }) => {
    const valueText = safeStringify(value);
    const combined = `${key || ''}\n${valueText || ''}`;

    results.push({
      severity: HIGH_RISK_PATTERN.test(combined)
        ? 'HIGH?'
        : KEYWORD_PATTERN.test(combined)
          ? 'REVIEW'
          : 'INFO',
      area,
      key,
      location,
      valuePreview: valueText.slice(0, 500),
      fullValue: valueText,
    });
  };

  console.log('%cClient Exposure Test Started', 'font-weight:bold;color:#4ade80');

  Object.keys(window).forEach((key) => {
    if (!KEYWORD_PATTERN.test(key)) return;

    let value;
    try {
      value = window[key];
    } catch (err) {
      value = `[Access error: ${err.message}]`;
    }

    addResult({
      area: 'window',
      key,
      value,
      location: `window.${key}`,
    });
  });

  const frameworkGlobals = [
    '__NEXT_DATA__',
    '__NUXT__',
    '___gatsby',
    '__INITIAL_STATE__',
    '__APP_CONFIG__',
    '__ENV',
    '__env',
    'env',
    'CONFIG',
    'runtimeConfig',
  ];

  frameworkGlobals.forEach((key) => {
    if (window[key] !== undefined) {
      addResult({
        area: 'framework-global',
        key,
        value: window[key],
        location: `window.${key}`,
      });
    }
  });

  const checkStorage = (storage, storageName) => {
    try {
      for (let i = 0; i < storage.length; i++) {
        const key = storage.key(i);
        const value = storage.getItem(key);

        if (KEYWORD_PATTERN.test(key) || KEYWORD_PATTERN.test(value || '')) {
          addResult({
            area: storageName,
            key,
            value,
            location: `${storageName}.${key}`,
          });
        }
      }
    } catch (err) {
      addResult({
        area: storageName,
        key: 'storage_access_error',
        value: err.message,
        location: storageName,
      });
    }
  };

  checkStorage(localStorage, 'localStorage');
  checkStorage(sessionStorage, 'sessionStorage');

  document.cookie
    .split(';')
    .map((cookie) => cookie.trim())
    .filter(Boolean)
    .forEach((cookie) => {
      if (KEYWORD_PATTERN.test(cookie)) {
        const [key, ...rest] = cookie.split('=');
        addResult({
          area: 'cookie',
          key,
          value: rest.join('='),
          location: `document.cookie: ${key}`,
        });
      }
    });

  Array.from(document.scripts).forEach((script) => {
    const src = script.src || '[inline script]';

    if (KEYWORD_PATTERN.test(src)) {
      addResult({
        area: 'script-url',
        key: 'script',
        value: src,
        location: src,
      });
    }

    if (!script.src && KEYWORD_PATTERN.test(script.textContent || '')) {
      addResult({
        area: 'inline-script',
        key: 'inline script contains suspicious keyword',
        value: script.textContent.slice(0, 3000),
        location: 'inline script tag',
      });
    }
  });

  const commonPaths = [
    '/.env',
    '/.env.local',
    '/.env.production',
    '/.env.development',
    '/config.json',
    '/runtime-config.json',
    '/env.js',
    '/config.js',
    '/settings.json',
  ];

  for (const path of commonPaths) {
    try {
      const url = new URL(path, location.origin).toString();

      const response = await fetch(url, {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
      });

      const contentType = response.headers.get('content-type') || '';
      const text = await response.text();
      const trimmed = text.trim().toLowerCase();

      const looksLikeHtml =
        trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html');

      const looksInteresting =
        response.ok &&
        text &&
        !looksLikeHtml &&
        (
          KEYWORD_PATTERN.test(text) ||
          path.includes('.env') ||
          contentType.includes('json') ||
          contentType.includes('javascript') ||
          contentType.includes('text/plain')
        );

      if (looksInteresting) {
        addResult({
          area: 'public-file',
          key: path,
          value: text.slice(0, 3000),
          location: url,
        });
      }
    } catch {
      // Missing or blocked files are fine.
    }
  }

  console.log('%cClient Exposure Test Finished', 'font-weight:bold;color:#60a5fa');

  if (results.length === 0) {
    console.log('%cPASS: No suspicious client-exposed values found by this console test.', 'font-weight:bold;color:#4ade80');
    return [];
  }

  console.table(
    results.map(({ severity, area, key, location, valuePreview }) => ({
      severity,
      area,
      key,
      location,
      valuePreview,
    }))
  );

  console.log('Full results:', results);
  console.warn('Review all HIGH? and REVIEW results. Some may be normal public config, but real secrets must not appear client-side.');

  return results;
})();
```

## How To Read The Result

Good results:

```text
PASS: No suspicious client-exposed values found by this console test.
```

Also usually normal:

```text
FontAwesomeConfig
credentialless
clientInformation
NEXT_PUBLIC_SITE_URL
NEXT_PUBLIC_API_URL
Stripe publishable key: pk_live_...
Firebase public config
Supabase anon key, if database Row Level Security is correctly configured
```

Bad results that require investigation:

```text
DATABASE_URL
JWT_SECRET
SESSION_SECRET
STRIPE_SECRET_KEY
AWS_SECRET_ACCESS_KEY
SUPABASE_SERVICE_ROLE_KEY
OPENAI_API_KEY
PRIVATE_KEY
SMTP_PASSWORD
GITHUB_TOKEN
```

## Reporting Template

```text
Issue: Sensitive value appears to be exposed client-side

URL:
Location:
Key:
Value preview:
Severity:

Risk:
Anyone who can open the website in a browser may be able to read this value.

Recommendation:
Move the value to server-only configuration. Do not include secrets in public environment variables, browser JavaScript, page props, localStorage, sessionStorage, readable cookies, source maps, or public config files.
```

Mask sensitive values in reports:

```text
sk_live_51xxx...abcd
```

## Important Limitations

This script does not prove the application is secure. It only checks client-visible exposure. A complete security review should also test:

- Authentication and session handling
- Authorization and access control
- API response leakage
- Server-side environment configuration
- Database access rules
- Input validation
- XSS
- SQL injection
- File uploads
- CORS and security headers
- Production source map exposure

