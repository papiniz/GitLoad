import en from './en.json';
import tr from './tr.json';
import de from './de.json';

export type Lang = 'en' | 'tr' | 'de';
const bundles: Record<Lang, Record<string, Record<string, string>>> = { en, tr, de };

export function t(lang: Lang, path: string): string {
  const [sec, key] = path.split('.');
  return bundles[lang]?.[sec]?.[key] ?? bundles.en?.[sec]?.[key] ?? path;
}
