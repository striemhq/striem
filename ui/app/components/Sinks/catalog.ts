/**
 * The sink catalog (GET /destinations/catalog and /notifications/catalog).
 *
 * - `sinks`: the Vector sink types, generated from Vector's docs by
 *   scripts/gen_vector_sinks.py, in the same node format as the source
 *   catalog (see Sources/catalog.ts). Vector's `file` and `clickhouse` sinks
 *   are left out, because StrIEM's own destinations replace them.
 * - `products`: the services that events or alerts go to (Slack, Splunk, an
 *   S3 archive, ...), generated from products/sinks/*.toml by
 *   `scripts/gen_products.py --kind sinks`, for this category only.
 * - `builtin`: StrIEM's own sinks in this category (type -> title).
 */

import { OptionCatalog, OptionNode, matches, rank, terms } from "../Sources/catalog";

export type SinkCategory = "destinations" | "notifications";

export interface SinkSpec {
  title: string;
  description: string;
  options: Record<string, OptionNode>;
}

/** A value for a `{{name}}` placeholder in a delivery's VRL. */
export interface Param {
  name: string;
  title: string;
  description?: string;
  required?: boolean;
  default?: string;
}

export interface SinkDelivery {
  id: string;
  title: string;
  /** A catalog sink type. */
  transport: string;
  description?: string;
  basic?: string[];
  preset?: Record<string, unknown>;
  /** The VRL that formats each event before the sink. */
  vrl?: string;
  params?: Param[];
}

export interface SinkProduct {
  title: string;
  vendor: string;
  category: string;
  aliases: string[];
  description?: string;
  vrl?: string;
  deliveries: SinkDelivery[];
}

export interface SinkCatalog extends OptionCatalog {
  sinks: Record<string, SinkSpec>;
  products: Record<string, SinkProduct>;
  categories: Record<string, string>;
  builtin: Record<string, string>;
}

const cached: Partial<Record<SinkCategory, Promise<SinkCatalog>>> = {};

/** Fetches a category's catalog once per page load. */
export function fetchSinkCatalog(category: SinkCategory): Promise<SinkCatalog> {
  if (!cached[category]) {
    cached[category] = fetch(`${process.env.NEXT_PUBLIC_API_URL}/${category}/catalog`).then(async (response) => {
      if (!response.ok) {
        delete cached[category];
        throw new Error(`Failed to load the ${category} catalog: ${response.status} ${await response.text()}`);
      }
      return response.json();
    });
  }
  return cached[category]!;
}

/** Returns a label for a sink type: built-in or catalog title, or the type. */
export function sinkTypeLabel(type: string, catalog: SinkCatalog | null): string {
  return catalog?.builtin[type] ?? catalog?.sinks[type]?.title ?? type;
}

/** Returns the label of a saved sink: its product's title, else its type's. */
export function sinkLabel(
  sink: { sinktype?: string; product?: string | null },
  catalog: SinkCatalog | null,
): string {
  const product = sink.product ? catalog?.products[sink.product] : undefined;
  // A saved Local Files sink has the Vector type name `file`.
  const type = sink.sinktype === "file" ? "local_file" : (sink.sinktype ?? "");
  return product?.title ?? sinkTypeLabel(type, catalog);
}

export function deliveryVrl(product: SinkProduct | undefined, delivery: SinkDelivery | undefined): string {
  return delivery?.vrl ?? product?.vrl ?? "";
}

/** One search result: a product, a built-in sink, or a bare sink type. */
export type SinkResult =
  | { kind: "product"; id: string; product: SinkProduct }
  | { kind: "builtin" | "transport"; id: string; title: string; description: string };

const BUILTIN_DESCRIPTIONS: Record<string, string> = {
  local_file: "Parquet files, one set per OCSF class. Explore queries them.",
  clickhouse: "A ClickHouse table that StrIEM creates. Explore can query it.",
};

/**
 * Searches the products, the built-in sinks and the sink types, as the source
 * picker does. A product matches on its title, vendor, aliases and the sink
 * types it uses ("s3" finds the S3 archive).
 */
export function searchSinks(
  catalog: SinkCatalog,
  query: string,
): { products: SinkResult[]; builtin: SinkResult[]; transports: SinkResult[] } {
  const products: SinkResult[] = Object.entries(catalog.products)
    .filter(([id, p]) => {
      const transports = p.deliveries.flatMap((d) => [d.transport, sinkTypeLabel(d.transport, catalog)]);
      return matches(query, terms([id, p.title, p.vendor, ...p.aliases, ...transports]));
    })
    .sort(([, a], [, b]) => rank(query, a.title) - rank(query, b.title) || a.title.localeCompare(b.title))
    .map(([id, product]) => ({ kind: "product", id, product }));

  const builtin: SinkResult[] = Object.entries(catalog.builtin)
    .filter(([id, title]) => matches(query, terms([id, title, "striem"])))
    .map(([id, title]) => ({ kind: "builtin", id, title, description: BUILTIN_DESCRIPTIONS[id] ?? "" }));

  const transports: SinkResult[] = Object.entries(catalog.sinks)
    .filter(([id, s]) => matches(query, terms([id, s.title])))
    .sort(([, a], [, b]) => rank(query, a.title) - rank(query, b.title) || a.title.localeCompare(b.title))
    .map(([id, s]) => ({ kind: "transport", id, title: s.title, description: s.description }));

  return { products, builtin, transports };
}
