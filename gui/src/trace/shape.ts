/** A description of JSON from which its type, its check and its JSON Schema all follow. */
export interface Shape<T> {
  /** Returns `value`, or throws an error that names the place and the rule but never quotes the value. */
  read(value: unknown, at: string): T;
  schema: Schema;
}
export type Schema = { [key: string]: unknown };
export type Of<S> = S extends Shape<infer T> ? T : never;

const refuse = (at: string, rule: string): never => { throw new Error(`${at} ${rule}.`); };

export const count: Shape<number> = {
  read: (value, at) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : refuse(at, 'must be a whole number, zero or more'),
  schema: { type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER },
};

export const flag: Shape<boolean> = {
  read: (value, at) => typeof value === 'boolean' ? value : refuse(at, 'must be true or false'),
  schema: { type: 'boolean' },
};

/** Text on one line. The limit counts UTF-16 units. */
export const text = (most: number): Shape<string> => ({
  read: (value, at) => typeof value === 'string' && value !== '' && value.length <= most && !/[\u0000-\u001f\u007f-\u009f]/.test(value) ? value : refuse(at, `must be text of 1 to ${most} characters without control characters`),
  schema: { type: 'string', minLength: 1, maxLength: most, pattern: '^[^\\u0000-\\u001f\\u007f-\\u009f]*$' },
});

export const source = (most: number): Shape<string> => ({
  read: (value, at) => typeof value === 'string' && value.length <= most ? value : refuse(at, `must be text of at most ${most} characters`),
  schema: { type: 'string', maxLength: most },
});

export const hex = (most: number): Shape<string> => ({
  read: (value, at) => typeof value === 'string' && value.length <= most && /^(?:[0-9a-f]{2})*$/.test(value) ? value : refuse(at, `must be at most ${most} lowercase hex digits, two for each byte`),
  schema: { type: 'string', maxLength: most, pattern: '^(?:[0-9a-f]{2})*$' },
});

export const one = <const T extends string>(...names: T[]): Shape<T> => ({
  read: (value, at) => names.find(name => name === value) ?? refuse(at, `must be one of: ${names.join(', ')}`),
  schema: { enum: names },
});

export const nullable = <T>(shape: Shape<T>): Shape<T | null> => ({
  read: (value, at) => value === null ? null : shape.read(value, at),
  schema: { anyOf: [{ type: 'null' }, shape.schema] },
});

export const list = <T>(item: Shape<T>, most: number): Shape<T[]> => ({
  read(value, at) {
    if (!Array.isArray(value) || value.length > most) return refuse(at, `must be a list of at most ${most}`);
    value.forEach((entry, n) => item.read(entry, `${at}[${n}]`));
    return value as T[];
  },
  schema: { type: 'array', items: item.schema, maxItems: most },
});

type Fields = { [name: string]: Shape<unknown> };
type Record<F extends Fields> = { [K in keyof F]: Of<F[K]> };
export interface RecordShape<F extends Fields> extends Shape<Record<F>> { fields: F }

const isObject = (value: unknown): value is { [key: string]: unknown } => value !== null && typeof value === 'object' && !Array.isArray(value);
const hasExactly = (value: { [key: string]: unknown }, names: string[]) => Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));

export function record<F extends Fields>(fields: F): RecordShape<F> {
  const names = Object.keys(fields);
  return {
    fields,
    read(value, at) {
      if (!isObject(value) || !hasExactly(value, names)) return refuse(at, `must have exactly these fields: ${names.join(', ')}`);
      for (const name of names) fields[name]!.read(value[name], `${at}.${name}`);
      return value as Record<F>;
    },
    schema: { type: 'object', properties: Object.fromEntries(names.map(name => [name, fields[name]!.schema])), required: names, additionalProperties: false },
  };
}

/** One of several records. No two of them may accept the same value. */
export function either<R extends RecordShape<Fields>[]>(...records: R): Shape<Of<R[number]>> {
  return {
    read(value, at) {
      for (const shape of records) {
        if (!isObject(value) || !hasExactly(value, Object.keys(shape.fields))) continue;
        if ('kind' in shape.fields && !accepts(shape.fields['kind']!, value['kind'])) continue;
        return shape.read(value, at) as Of<R[number]>;
      }
      return refuse(at, `must have the fields of one of: ${records.map(shape => `{${Object.keys(shape.fields).join(', ')}}`).join(', ')}`);
    },
    schema: { oneOf: records.map(shape => shape.schema) },
  };
}

function accepts(shape: Shape<unknown>, value: unknown) {
  try { shape.read(value, ''); return true; } catch { return false; }
}
