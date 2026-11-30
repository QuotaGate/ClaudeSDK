/** Inputs nested deeper than this are not copied (fail closed). */
const MAX_DEPTH = 64;
/** Inputs with more values than this are not copied (fail closed). */
const MAX_NODES = 100_000;

export type CopyResult = { ok: true; value: unknown } | { ok: false };

/**
 * Deep, frozen copy of a JSON-like tool input (WP1, bound approvals).
 *
 * Copies plain objects, arrays, Dates and primitives. Each property is read exactly once,
 * so getters and proxies cannot show one value to the policy and another to the executor.
 * Returns `{ ok: false }` for functions, symbols, class instances, Maps, Sets, typed arrays,
 * cycles, very deep or very large inputs. guardTool treats that as `error_blocked`.
 */
export function frozenCopy(input: unknown): CopyResult {
  let nodes = 0;
  const onPath = new Set<object>();
  const copy = (v: unknown, depth: number): unknown => {
    if (++nodes > MAX_NODES || depth > MAX_DEPTH) throw NOT_COPYABLE;
    if (v === null || v === undefined) return v;
    const t = typeof v;
    if (t === 'string' || t === 'number' || t === 'boolean' || t === 'bigint') return v;
    if (t !== 'object') throw NOT_COPYABLE;
    const obj = v as object;
    if (onPath.has(obj)) throw NOT_COPYABLE;
    if (obj instanceof Date) return Object.freeze(new Date(obj.getTime()));
    onPath.add(obj);
    let out: unknown;
    if (Array.isArray(obj)) {
      const len = obj.length;
      const arr: unknown[] = new Array<unknown>(len);
      for (let i = 0; i < len; i++) arr[i] = copy((obj as unknown[])[i], depth + 1);
      out = arr;
    } else {
      const proto = Object.getPrototypeOf(obj) as unknown;
      if (proto !== Object.prototype && proto !== null) throw NOT_COPYABLE;
      const rec: Record<string, unknown> = {};
      for (const key of Object.keys(obj)) {
        const value = copy((obj as Record<string, unknown>)[key], depth + 1);
        Object.defineProperty(rec, key, {
          value,
          enumerable: true,
          writable: false,
          configurable: false,
        });
      }
      out = rec;
    }
    onPath.delete(obj);
    return Object.freeze(out);
  };
  try {
    return { ok: true, value: copy(input, 0) };
  } catch {
    return { ok: false };
  }
}

const NOT_COPYABLE = new Error('input not copyable');
