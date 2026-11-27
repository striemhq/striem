/**
 * The source catalog (GET /sources/catalog).
 *
 * - `sources`: the Vector source types (transports), generated from Vector's
 *   docs by scripts/gen_vector_sources.py; see that script for the node
 *   format. Shared option groups (tls, decoding, AWS auth, ...) are in
 *   `shared`, and options refer to them with `{ "$ref": name }`.
 * - `products`: the software that logs come from (Okta, AWS CloudTrail, ...),
 *   generated from products/*.toml by scripts/gen_products.py. Each product
 *   has one or more deliveries: a transport, plus the options that it fixes
 *   (`preset`) and the ones to show in basic mode (`basic`).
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
  /** Shown in basic mode. Required options are always shown. */
  basic?: boolean;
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

export interface Logsource {
  vendor?: string;
  product?: string;
  service?: string;
}

/** One way a product can deliver its logs. */
export interface Delivery {
  id: string;
  title: string;
  /** A catalog source type, or `http` for StrIEM's own HTTP input. */
  transport: string;
  description?: string;
  /** Dotted option paths to show in basic mode, in place of the transport's own. */
  basic?: string[];
  /** Fixed option values, by dotted path. They are not shown in the form. */
  preset?: Record<string, unknown>;
  /** VRL that runs before the logsource tag, for example to unwrap a batch. */
  pre_vrl?: string;
  /** The OCSF mapping for this delivery, when it differs from the product's. */
  vrl?: string;
}

/** A piece of software that logs come from. */
export interface Product {
  title: string;
  vendor: string;
  category: string;
  aliases: string[];
  description?: string;
  logsource: Logsource;
  /** The OCSF mapping. A product without one needs the user's own. */
  vrl?: string;
  deliveries: Delivery[];
}

/**
 * What the option helpers and the option form need: the shared option groups
 * that `$ref`s point to. Both the source catalog and the sink catalog
 * (Sinks/catalog.ts) implement this interface.
 */
export interface OptionCatalog {
  vector_version?: string;
  shared: Record<string, OptionNode>;
}

export interface Catalog extends OptionCatalog {
  sources: Record<string, SourceSpec>;
  products: Record<string, Product>;
  categories: Record<string, string>;
}

/** StrIEM's own HTTP input, which is not a catalog source. */
export const HTTP_TRANSPORT = "http";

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

/** Follows a `$ref` to its shared group. The referring node's own flags (`basic`) are kept. */
export function resolve(node: OptionNode, catalog: OptionCatalog): OptionNode {
  if (!node.$ref) return node;
  const group = catalog.shared[node.$ref];
  if (!group) return node;
  const { $ref: _ref, ...own } = node;
  return { ...group, ...own };
}

/** Returns whether a value counts as unset. */
export function isUnset(value: unknown): boolean {
  if (value === undefined || value === null || value === "") return true;
  if (Array.isArray(value)) return value.length === 0;
  if (typeof value === "object") return Object.keys(value as object).length === 0;
  return false;
}

/**
 * Returns whether an option applies, from its `relevant_when` condition
 * (`key = "value"` clauses joined by `or`). An unset sibling uses its default.
 * This is the same rule as the API's validator.
 */
export function isRelevant(
  node: OptionNode,
  schema: Record<string, OptionNode>,
  values: Values,
  catalog: OptionCatalog,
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

/** Returns the union variant that a value uses: the first whose required options are all set. */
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
export function clean(schema: Record<string, OptionNode>, values: Values, catalog: OptionCatalog): Values {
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

function cleanValue(node: OptionNode, value: unknown, catalog: OptionCatalog): unknown {
  if (node.type !== "object" || typeof value !== "object" || value === null || Array.isArray(value)) {
    return value;
  }
  if (node.variants) {
    const variant = node.variants[pickVariant(node, value as Values) ?? ""];
    return variant ? clean(variant.options, value as Values, catalog) : value;
  }
  return node.options ? clean(node.options, value as Values, catalog) : value;
}

/** Returns a label for a source type: the catalog title, or the type. */
export function sourceTypeLabel(type: string, catalog: Catalog | null): string {
  if (type === HTTP_TRANSPORT || type === "http_server") return "HTTP";
  return catalog?.sources[type]?.title ?? type;
}

/** Returns the label of a saved source: its product's title, else its transport's. */
export function sourceLabel(
  source: { sourcetype?: string; product?: string | null },
  catalog: Catalog | null,
): string {
  const product = source.product ? catalog?.products?.[source.product] : undefined;
  return product?.title ?? sourceTypeLabel(source.sourcetype ?? "", catalog);
}

/** Returns the OCSF mapping of a product's delivery, if there is one. */
export function deliveryVrl(product: Product | undefined, delivery: Delivery | undefined): string | undefined {
  return delivery?.vrl ?? product?.vrl ?? undefined;
}

/** The starting form state: a product's VRL and logsource, or empty for a bare transport. */
export function fromDelivery(product?: Product, delivery?: Delivery) {
  return {
    name: "",
    vrl: deliveryVrl(product, delivery) ?? "",
    logsource: {
      vendor: product?.logsource.vendor ?? "",
      product: product?.logsource.product ?? "",
      service: product?.logsource.service ?? "",
    },
    // The preset is hidden, but the fields that depend on it need its values to apply.
    options: applyPreset({}, delivery?.preset),
  };
}

/** Sets a value at a dotted path (`decoding.codec`), making the objects on the way. */
export function setPath(values: Values, path: string, value: unknown): Values {
  const [head, ...rest] = path.split(".");
  if (rest.length === 0) return { ...values, [head]: value };
  const inner = values[head];
  const child = inner && typeof inner === "object" && !Array.isArray(inner) ? (inner as Values) : {};
  return { ...values, [head]: setPath(child, rest.join("."), value) };
}

/** Returns the options with a delivery's preset applied over them. */
export function applyPreset(values: Values, preset: Record<string, unknown> | undefined): Values {
  return Object.entries(preset ?? {}).reduce((out, [path, value]) => setPath(out, path, value), values);
}

/**
 * What the form shows. In basic mode an option is shown if it is required or
 * basic: from the `basic` list when one is given (a delivery's), else from
 * the catalog's `basic` flags. Hidden options (a delivery's preset) are never
 * shown. Lists are dotted paths relative to the current object.
 */
export interface View {
  advanced: boolean;
  basic?: string[];
  hidden?: string[];
}

/** Returns whether `name` shows in basic mode at this level. */
export function isBasic(name: string, node: OptionNode, basic: string[] | undefined): boolean {
  if (node.required) return true;
  if (!basic) return !!node.basic;
  return basic.some((p) => p === name || p.startsWith(`${name}.`));
}

/** Returns the view for the fields inside the option `name`. */
export function childView(view: View, name: string): View {
  const under = (list?: string[]) => {
    const nested = (list ?? []).filter((p) => p.startsWith(`${name}.`)).map((p) => p.slice(name.length + 1));
    return nested.length ? nested : undefined;
  };
  return { advanced: view.advanced, basic: under(view.basic), hidden: under(view.hidden) };
}

/**
 * Returns whether the user still has to fill in the required option `name`:
 * it isn't hidden by a preset, and, if it's an object with hidden fields, at
 * least one required option inside it applies and isn't hidden. For example,
 * a required `encoding` whose `codec` a product presets needs nothing more.
 */
export function stillRequired(
  name: string,
  node: OptionNode,
  value: unknown,
  view: View,
  catalog: OptionCatalog,
): boolean {
  if (!node.required || (view.hidden ?? []).includes(name)) return false;
  if (node.type !== "object" || !node.options) return true;
  const inner = childView(view, name);
  if (!inner.hidden) return true;
  const schema = node.options;
  const values = value && typeof value === "object" && !Array.isArray(value) ? (value as Values) : {};
  return Object.entries(schema).some(([child, raw]) => {
    const childNode = resolve(raw, catalog);
    // An option for another codec (`avro` when the codec is preset) does not count.
    return (
      isRelevant(childNode, schema, values, catalog) && stillRequired(child, childNode, values[child], inner, catalog)
    );
  });
}

/** One search result: a product, or a bare transport. */
export type SearchResult =
  | { kind: "product"; id: string; product: Product }
  | { kind: "transport"; id: string; title: string; description: string };

export function tokens(text: string): string[] {
  return text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

/** Search terms: the words, and each two adjacent words joined ("palo alto" -> "paloalto"). */
export function terms(texts: string[]): string[] {
  const out = new Set<string>();
  for (const text of texts) {
    const words = tokens(text);
    words.forEach((w, i) => {
      out.add(w);
      if (i + 1 < words.length) out.add(w + words[i + 1]);
    });
    out.add(words.join(""));
  }
  return [...out];
}

/** Returns whether every query word starts some term, or the whole query (without spaces) does. */
export function matches(query: string, haystack: string[]): boolean {
  const words = tokens(query);
  if (words.length === 0) return true;
  if (words.every((w) => haystack.some((t) => t.startsWith(w)))) return true;
  const joined = words.join("");
  return haystack.some((t) => t.startsWith(joined));
}

/**
 * Searches the products and the transports. A product matches on its title,
 * vendor, aliases, category, and the transports it can use ("s3" finds
 * CloudTrail). Products come first.
 */
export function search(catalog: Catalog, query: string): { products: SearchResult[]; transports: SearchResult[] } {
  const products: SearchResult[] = Object.entries(catalog.products ?? {})
    .filter(([id, p]) => {
      const transports = p.deliveries.flatMap((d) => [d.transport, sourceTypeLabel(d.transport, catalog)]);
      return matches(
        query,
        terms([id, p.title, p.vendor, p.category, catalog.categories?.[p.category] ?? "", ...p.aliases, ...transports]),
      );
    })
    .sort(([, a], [, b]) => rank(query, a.title) - rank(query, b.title) || a.title.localeCompare(b.title))
    .map(([id, product]) => ({ kind: "product", id, product }));

  const all: [string, string, string][] = [
    [HTTP_TRANSPORT, "HTTP", "Accept JSON pushed over HTTP, for example webhooks."],
    ...Object.entries(catalog.sources).map(([id, s]) => [id, s.title, s.description] as [string, string, string]),
  ];
  const transports: SearchResult[] = all
    .filter(([id, title]) => matches(query, terms([id, title])))
    .sort(([, a], [, b]) => rank(query, a) - rank(query, b) || a.localeCompare(b))
    .map(([id, title, description]) => ({ kind: "transport", id, title, description }));

  return { products, transports };
}

/** Ranks a result: 0 when the title starts with the query, else 1. */
export function rank(query: string, title: string): number {
  const q = tokens(query).join("");
  return q && tokens(title).join("").startsWith(q) ? 0 : 1;
}
