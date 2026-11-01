/**
 * The catalog of Vector source types (GET /sources/catalog). It is generated
 * from Vector's docs by scripts/gen_vector_sources.py; see that script for the
 * node format. Shared option groups (tls, decoding, AWS auth, ...) are in
 * `shared`, and options refer to them with `{ "$ref": name }`.
 */

export interface OptionNode {
  $ref?: string;
  type?: "string" | "uint" | "float" | "bool" | "char" | "array" | "object" | "map";
  description?: string;
  required?: boolean;
  relevant_when?: string;
  enum?: Record<string, string>;
  default?: unknown;
  example?: unknown;
  unit?: string;
  secret?: boolean;
  items?: OptionNode;
  options?: Record<string, OptionNode>;
  values?: OptionNode;
  variants?: Record<string, Variant>;
}

export interface Variant {
  title: string;
  description?: string;
  options: Record<string, OptionNode>;
}

export interface SourceSpec {
  title: string;
  description: string;
  outputs: string[];
  options: Record<string, OptionNode>;
}

export interface Catalog {
  vector_version?: string;
  shared: Record<string, OptionNode>;
  sources: Record<string, SourceSpec>;
}

export type Values = Record<string, unknown>;

let cached: Promise<Catalog> | null = null;

/** Fetches the catalog once per page load. */
export function fetchCatalog(): Promise<Catalog> {
  if (!cached) {
    cached = fetch(`${process.env.NEXT_PUBLIC_API_URL}/sources/catalog`).then(async (response) => {
      if (!response.ok) {
        cached = null;
        throw new Error(`Failed to load the source catalog: ${response.status} ${await response.text()}`);
      }
      return response.json();
    });
  }
  return cached;
}

/** Follows a `$ref` to its shared group. */
export function resolve(node: OptionNode, catalog: Catalog): OptionNode {
  return node.$ref ? catalog.shared[node.$ref] ?? node : node;
}

/** Tells if a value counts as unset. */
export function isUnset(value: unknown): boolean {
  if (value === undefined || value === null || value === "") return true;
  if (Array.isArray(value)) return value.length === 0;
  if (typeof value === "object") return Object.keys(value as object).length === 0;
  return false;
}

/**
 * Tells if an option applies, from its `relevant_when` condition
 * (`key = "value"` clauses joined by `or`). An unset sibling uses its default.
 * This is the same rule as the API's validator.
 */
export function isRelevant(
  node: OptionNode,
  schema: Record<string, OptionNode>,
  values: Values,
  catalog: Catalog,
): boolean {
  if (!node.relevant_when) return true;
  return node.relevant_when.split(" or ").some((clause) => {
    const [key, expected] = clause.split("=").map((s) => s.trim());
    if (expected === undefined) return true;
    const sibling = schema[key] ? resolve(schema[key], catalog) : undefined;
    const value = values[key] ?? sibling?.default;
    return value !== undefined && String(value) === expected.replace(/^"|"$/g, "");
  });
}

/** The variant of a union that a value uses: the first whose required options are all set. */
export function pickVariant(node: OptionNode, value: Values): string | undefined {
  const variants = Object.entries(node.variants ?? {});
  const withRequired = variants.filter(([, v]) => Object.values(v.options).some((o) => o.required));
  for (const [key, variant] of withRequired) {
    const required = Object.entries(variant.options).filter(([, o]) => o.required);
    if (required.every(([name]) => !isUnset(value[name]))) return key;
  }
  return variants.find(([, v]) => !Object.values(v.options).some((o) => o.required))?.[0];
}

/**
 * Cleans the values for the API: drops unset values, and the options that do
 * not apply (for example `address` after `mode` changed to a Unix socket).
 */
export function clean(schema: Record<string, OptionNode>, values: Values, catalog: Catalog): Values {
  const out: Values = {};
  for (const [name, value] of Object.entries(values)) {
    const raw = schema[name];
    if (!raw) continue;
    const node = resolve(raw, catalog);
    if (!isRelevant(node, schema, values, catalog)) continue;
    const cleaned = cleanValue(node, value, catalog);
    if (!isUnset(cleaned)) out[name] = cleaned;
  }
  return out;
}

function cleanValue(node: OptionNode, value: unknown, catalog: Catalog): unknown {
  if (node.type !== "object" || typeof value !== "object" || value === null || Array.isArray(value)) {
    return value;
  }
  if (node.variants) {
    const variant = node.variants[pickVariant(node, value as Values) ?? ""];
    return variant ? clean(variant.options, value as Values, catalog) : value;
  }
  return node.options ? clean(node.options, value as Values, catalog) : value;
}

/** A label for a source type: the catalog title, a preset name, or the type. */
export function sourceTypeLabel(type: string, catalog: Catalog | null): string {
  const presets: Record<string, string> = { aws_cloudtrail: "AWS CloudTrail", okta: "Okta", http: "HTTP" };
  return presets[type] ?? catalog?.sources[type]?.title ?? type;
}
