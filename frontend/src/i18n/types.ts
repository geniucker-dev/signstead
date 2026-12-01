import type en from './messages/en';

export type MessageKey = keyof typeof en;
export type MessageCatalog = { readonly [Key in MessageKey]: string };

type Placeholders<Text extends string> =
  Text extends `${string}{{${infer Name}}}${infer Rest}` ? Name | Placeholders<Rest> : never;

type InvalidMessageKeys<Catalog extends MessageCatalog> = {
  [Key in MessageKey]: [
    Exclude<Placeholders<Catalog[Key]>, Placeholders<(typeof en)[Key]>>
    | Exclude<Placeholders<(typeof en)[Key]>, Placeholders<Catalog[Key]>>,
  ] extends [never] ? never : Key;
}[MessageKey];

export function defineCatalog<const Catalog extends MessageCatalog>(
  catalog: Catalog & Record<Exclude<keyof Catalog, MessageKey> | InvalidMessageKeys<Catalog>, never>,
): Catalog {
  return catalog;
}

export type MessageValue = string | number;
export type MessageArguments<Key extends MessageKey, Value = MessageValue> =
  [Placeholders<(typeof en)[Key]>] extends [never]
    ? []
    : [parameters: Record<Placeholders<(typeof en)[Key]>, Value>];

export type Translate = <Key extends MessageKey>(key: Key, ...args: MessageArguments<Key>) => string;

export type CountMessageKey = {
  [Key in MessageKey]: [Placeholders<(typeof en)[Key]>] extends ['count']
    ? 'count' extends Placeholders<(typeof en)[Key]> ? Key : never
    : never;
}[MessageKey];

export type PluralMessages = Partial<Record<Intl.LDMLPluralRule, CountMessageKey>> & { other: CountMessageKey };
