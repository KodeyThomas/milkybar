import { trace, VERSION } from './format.ts';
import { path } from './path.ts';

/** `$defs.path` is what each text in `paths` holds. The CLI reads this file to check a trace. */
export const schemaFile = () => `${JSON.stringify({ $schema: 'https://json-schema.org/draft/2020-12/schema', title: VERSION, ...trace.schema, $defs: { path: path.schema } }, null, 1)}\n`;
