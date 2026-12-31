/**
 * jsdom under vitest does not always hand the app a working localStorage, and
 * the i18n provider, the theme hook, and the mascot all read one at mount. This
 * installs a minimal in-memory Storage so those real components run instead of
 * tripping over a broken global. It is an environment boundary — the same class
 * as the fetch and matchMedia shims in testUtils.ts — not a mock of the code
 * under test, which stays real.
 */

const backing = new Map<string, string>();

const memoryStorage = {
  getItem: (key: string): string | null => backing.get(key) ?? null,
  setItem: (key: string, value: string): void => {
    backing.set(key, value);
  },
  removeItem: (key: string): void => {
    backing.delete(key);
  },
  clear: (): void => {
    backing.clear();
  },
  key: (index: number): string | null => [...backing.keys()][index] ?? null,
  get length(): number {
    return backing.size;
  },
};

Object.defineProperty(globalThis, "localStorage", {
  configurable: true,
  writable: true,
  value: memoryStorage,
});