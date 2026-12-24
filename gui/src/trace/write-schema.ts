import { trace, VERSION } from './format.ts';

export const schemaFile = () => `${JSON.stringify({ $schema: 'https://json-schema.org/draft/2020-12/schema', title: VERSION, ...trace.schema }, null, 1)}\n`;
