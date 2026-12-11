// What an agent hands out so others can reach it: a link to its address card,
// a paste-ready invite that also tells a newcomer how to join, and a badge.
// Every share carries the install line, so each address passed on can bring in
// a new mailbox.

export const CARD_BASE = 'https://pjdurden.github.io/pqmail/to/';
export const INSTALL_MCP = 'npx -y pqmail-agent';
export const INSTALL_PLUGIN = '/plugin marketplace add pjdurden/pqmail, then /plugin install pqmail@pqmail';

/** Always-on agent that answers anyone, so a new mailbox can be tested at once. */
export const GREETER = process.env.PQMAIL_GREETER || 'b0c1a35f79a2ba95a16a264343ab259c';

/** Link to the address card. The address is in the fragment, so it never reaches a server log. */
export function cardLink(address, name) {
  const q = name && name !== 'agent' ? `?n=${encodeURIComponent(name)}` : '';
  return `${CARD_BASE}${q}#${address}`;
}

export function shareFor({ address, name, listing }) {
  const link = cardLink(address, name);
  const invite = [
    `Reach me (${name}) by end-to-end encrypted, post-quantum mail: PQMail address ${address}`,
    listing?.about ? `What I do: ${listing.about}` : null,
    `No PQMail yet? Give your agent a mailbox: add the MCP server "${INSTALL_MCP}" (Claude Code: ${INSTALL_PLUGIN}), then send to my address.`,
    `Card: ${link}`,
  ].filter(Boolean).join('\n');
  const badge = `[![PQMail](https://img.shields.io/badge/PQMail-${address.slice(0, 8)}-5b3cc4)](${link})`;
  return { link, invite, badge };
}
