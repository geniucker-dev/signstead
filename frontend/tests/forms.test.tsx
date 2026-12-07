import { expect, spyOn, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { createCopyValueStatus, Field, nextSegmentIndex, PasswordField, SegmentedControl } from '../src/forms';
import * as i18n from '../src/i18n/context';

test('copy status expires, resets on value changes, and ignores stale writes', async () => {
  const updates: string[] = [];
  let expire = () => {};
  const schedule = ((callback: () => void, delay: number) => {
    expect(delay).toBe(2000);
    expire = callback;
    return setTimeout(callback, delay);
  }) as typeof setTimeout;
  const copyStatus = createCopyValueStatus(status => updates.push(status), schedule);
  try {
    await copyStatus.copy(async () => {});
    expect(updates.at(-1)).toBe('copied');
    expire();
    expect(updates.at(-1)).toBe('idle');

    await copyStatus.copy(async () => { throw new Error('Clipboard denied'); });
    expect(updates.at(-1)).toBe('manual');
    copyStatus.reset();
    expect(updates.at(-1)).toBe('idle');

    await copyStatus.copy(async () => {});
    copyStatus.reset();
    const pending = Promise.withResolvers<void>();
    const request = copyStatus.copy(() => pending.promise);
    copyStatus.reset();
    pending.resolve();
    await request;
    expect(updates).toEqual(['copied', 'idle', 'manual', 'idle', 'copied', 'idle', 'idle']);
  } finally {
    copyStatus.cancel();
  }
});

test('field labels use unique IDs while preserving input names', () => {
  const translator = spyOn(i18n, 'useI18n').mockReturnValue({
    t: (key: string) => key,
  } as ReturnType<typeof i18n.useI18n>);
  try {
    const markup = renderToStaticMarkup(<>
      <Field name="email" label="First email" />
      <Field name="email" label="Second email" />
      <PasswordField name="password" autoComplete="current-password" label="First password" />
      <PasswordField name="password" autoComplete="current-password" label="Second password" />
      <Field id="explicit" name="email" label="Explicit ID" />
    </>);
    const ids = [...markup.matchAll(/<input id="([^"]+)"/g)].map(match => match[1]);
    const labelTargets = [...markup.matchAll(/<label[^>]* for="([^"]+)"/g)].map(match => match[1]);
    expect(new Set(ids).size).toBe(5);
    expect(labelTargets).toEqual(ids);
    expect(ids.at(-1)).toBe('explicit');
    expect(markup.match(/name="email"/g)).toHaveLength(3);
    expect(markup.match(/name="password"/g)).toHaveLength(2);
  } finally {
    translator.mockRestore();
  }
});

test('segmented control tabs to the checked option or falls back to the first', () => {
  const options = [{ value: 'first', label: 'First' }, { value: 'second', label: 'Second' }];
  function tabIndices(value: string) {
    const markup = renderToStaticMarkup(<SegmentedControl label="Example" value={value} options={options} onChange={() => {}} />);
    return [...markup.matchAll(/role="radio" tabindex="(-?\d)"/g)].map(match => match[1]);
  }
  expect(tabIndices('second')).toEqual(['-1', '0']);
  expect(tabIndices('missing')).toEqual(['0', '-1']);
});

test('segmented keyboard navigation wraps and handles Home and End', () => {
  expect(nextSegmentIndex('ArrowRight', 2, 3)).toBe(0);
  expect(nextSegmentIndex('ArrowDown', 1, 3)).toBe(2);
  expect(nextSegmentIndex('ArrowLeft', 0, 3)).toBe(2);
  expect(nextSegmentIndex('ArrowUp', 1, 3)).toBe(0);
  expect(nextSegmentIndex('Home', 1, 3)).toBe(0);
  expect(nextSegmentIndex('End', 1, 3)).toBe(2);
  expect(nextSegmentIndex('Tab', 1, 3)).toBeUndefined();
  expect(nextSegmentIndex('ArrowDown', 0, 0)).toBeUndefined();
});
