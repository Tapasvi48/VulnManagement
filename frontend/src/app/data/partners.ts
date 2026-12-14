/**
 * Partner organizations (OEM / MSP) for pickers, filters and the partner portal.
 *
 * Demo mode: the seeded partners (PARTNER_ORGS). Live mode: only organizations the data names: the
 * partner on live tickets (organization, or the party a case was split to), the support organization
 * and OEM of live assets, the organization of partner (OEM / MSP) users, and the contacts the user
 * adds. With an empty backend the list is empty; pages say how partners appear.
 */
import { assetsSlice, ticketsSlice, usersSlice, PARTNER_ORGS, INTERNAL_PARTY, type Asset, type Ticket, type User } from "./core";
import { contactsSlice, type Contact } from "./governance";
import { isLiveMode } from "./store";

/** What an empty partner list says in live mode. */
export const NO_PARTNERS_NOTE = "No partner organizations yet: they appear when tickets are assigned to an OEM or MSP, assets name a support organization or OEM, partner users are added, or you add a contact.";

const clean = (s?: string | null) => (s ?? "").trim();

export function partnerOrgsOf(tickets: Ticket[], assets: Asset[], users: User[], contacts: Contact[]): string[] {
  const seen = new Map<string, string>();
  const add = (o?: string | null) => {
    const n = clean(o);
    if (!n || n === INTERNAL_PARTY) return;
    const k = n.toLowerCase();
    if (!seen.has(k)) seen.set(k, n);
  };
  for (const t of tickets) { add(t.organization); add(t.party); }
  for (const u of users) if (u.role === "oem" || u.role === "msp") add(u.organization);
  for (const a of assets) { add(a.supportOrg); add(a.oem); }
  for (const c of contacts) add(c.organization);
  return [...seen.values()].sort((a, b) => a.localeCompare(b));
}

let memo: { k: unknown[]; out: string[] } | undefined;
function cached(tickets: Ticket[], assets: Asset[], users: User[], contacts: Contact[]) {
  const k = [tickets, assets, users, contacts];
  if (memo && memo.k.every((x, i) => x === k[i])) return memo.out;
  memo = { k, out: partnerOrgsOf(tickets, assets, users, contacts) };
  return memo.out;
}

/** Partner organizations now (outside React). */
export function partnerOrgs(): string[] {
  if (!isLiveMode()) return PARTNER_ORGS;
  return cached(ticketsSlice.get(), assetsSlice.get(), usersSlice.get(), contactsSlice.get());
}

/** Partner organizations (re-renders when the live data changes). */
export function usePartnerOrgs(): string[] {
  const tickets = ticketsSlice.use();
  const assets = assetsSlice.use();
  const users = usersSlice.use();
  const contacts = contactsSlice.use();
  if (!isLiveMode()) return PARTNER_ORGS;
  return cached(tickets, assets, users, contacts);
}
