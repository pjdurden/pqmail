// An apostrophe may be part of the name before the @ (o'brien@example.com), but
// one at the start is a quote.
const EMAIL_RE = /[^\s<>"',;:()][^\s<>",;:()]*@[^\s<>"',;:()]+\.[^\s<>"',;:()]+/g;

/** Every email address in a piece of text, in lower case. */
export const findEmails = (s) => (String(s || '').match(EMAIL_RE) || []).map((m) => m.toLowerCase());

/**
 * The entries of a recipient field: plain addresses, or "Name <address>" as
 * mail programs copy them. Anything else is returned as typed, so that a
 * mistake is shown to the user and not silently dropped.
 */
export function parseRecipients(s) {
  const out = [];
  for (const part of String(s || '').replace(/"[^"]*"\s*(?=<)/g, '').split(/[,;\n]+/)) {
    const named = [...part.matchAll(/<([^<>]*@[^<>]*)>/g)].map((m) => m[1]);
    const rest = part.replace(/[^<>@]*<[^<>]*@[^<>]*>/g, ' ');
    out.push(...named, ...rest.split(/\s+/));
  }
  return [...new Set(out.map((x) => x.trim().toLowerCase()).filter(Boolean))];
}
