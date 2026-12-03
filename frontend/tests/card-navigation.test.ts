import { expect, test } from 'bun:test';
import { cardFromHash, currentAppsTab, retainCards, toggleCard } from '../src/card_navigation';

test('cards start collapsed and toggle independently without mutating earlier state', () => {
  const initial = new Set<string>();
  const one = toggleCard(initial, 'first');
  const both = toggleCard(one, 'second');
  expect(initial.size).toBe(0);
  expect([...one]).toEqual(['first']);
  expect([...both]).toEqual(['first', 'second']);
  expect([...toggleCard(both, 'first')]).toEqual(['second']);
  expect([...retainCards(both, [{ id: 'first' }, { id: 'third' }])]).toEqual(['first']);
});

test('recognizes application and resource deep links', () => {
  expect(cardFromHash('#application-some-id')).toEqual({ section: 'applications', id: 'some-id' });
  expect(cardFromHash('#resource-some-id')).toEqual({ section: 'resources', id: 'some-id' });
  expect(cardFromHash('#resource-')).toBeUndefined();
  expect(cardFromHash('#audit')).toBeUndefined();
});

test('resets the connector tab when the last connector is deleted', () => {
  expect(currentAppsTab('applications', 3)).toBe('applications');
  expect(currentAppsTab('connectors', 3)).toBe('connectors');
  expect(currentAppsTab('connectors', 0)).toBe('applications');
});
