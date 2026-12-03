export type AppsTab = 'applications' | 'connectors';
export type CardTarget = { section: 'applications' | 'resources'; id: string };

export function toggleCard(cards: ReadonlySet<string>, id: string) {
  const next = new Set(cards);
  if (!next.delete(id)) next.add(id);
  return next;
}

export function retainCards(cards: Set<string>, entries: readonly { id: string }[]) {
  const retained = new Set(entries.filter(entry => cards.has(entry.id)).map(entry => entry.id));
  return retained.size === cards.size ? cards : retained;
}

export function cardFromHash(hash: string): CardTarget | undefined {
  if (hash.startsWith('#application-') && hash.length > 13) return { section: 'applications', id: hash.slice(13) };
  if (hash.startsWith('#resource-') && hash.length > 10) return { section: 'resources', id: hash.slice(10) };
}

export function currentAppsTab(tab: AppsTab, connectorCount: number): AppsTab {
  return connectorCount ? tab : 'applications';
}
