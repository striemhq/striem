"use client";

import { useEffect, useMemo, useState } from "react";
import { applyPreset, clean } from "../Sources/catalog";
import {
  SinkCatalog,
  SinkCategory,
  SinkDelivery,
  SinkProduct,
  SinkResult,
  fetchSinkCatalog,
  searchSinks,
  sinkTypeLabel,
} from "./catalog";
import SinkForm, { SinkState, emptySink, fromDelivery } from "./SinkForm";

interface AddSinkProps {
  category: SinkCategory;
  isOpen: boolean;
  onClose: () => void;
  onAdded: () => void;
}

type Step = "select" | "delivery" | "configure";
type Selection = { kind: SinkResult["kind"]; id: string } | null;

const NOUN: Record<SinkCategory, string> = { destinations: "Destination", notifications: "Notification" };

interface BuiltinState {
  local_file: { path: string };
  clickhouse: { endpoint: string; database: string; user: string; password: string };
}

const emptyBuiltin = (): BuiltinState => ({
  local_file: { path: "/data/storage" },
  clickhouse: { endpoint: "", database: "", user: "", password: "" },
});

const dropEmpty = (obj: Record<string, string>) =>
  Object.fromEntries(Object.entries(obj).filter(([, v]) => v.trim() !== ""));

/**
 * Adds a destination or a notification, like AddSource: search the products
 * and the sink types, pick a product's delivery when it has several, then
 * fill the basic (or advanced) form.
 */
export default function AddSink({ category, isOpen, onClose, onAdded }: AddSinkProps) {
  const noun = NOUN[category];
  const [step, setStep] = useState<Step>("select");
  const [selection, setSelection] = useState<Selection>(null);
  const [deliveryId, setDeliveryId] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [catalog, setCatalog] = useState<SinkCatalog | null>(null);
  const [query, setQuery] = useState("");
  const [sink, setSink] = useState<SinkState>(emptySink);
  const [builtin, setBuiltin] = useState<BuiltinState>(emptyBuiltin);

  useEffect(() => {
    if (!isOpen || catalog) return;
    fetchSinkCatalog(category)
      .then(setCatalog)
      .catch((err) => setError(err instanceof Error ? err.message : `Failed to load the ${category} catalog`));
  }, [isOpen, catalog, category]);

  const results = useMemo(
    () => (catalog ? searchSinks(catalog, query) : { products: [], builtin: [], transports: [] }),
    [catalog, query],
  );

  const product: SinkProduct | undefined = selection?.kind === "product" ? catalog?.products[selection.id] : undefined;
  const delivery: SinkDelivery | undefined = product?.deliveries.find((d) => d.id === deliveryId);
  const isBuiltin = selection?.kind === "builtin";
  // The sink type: the delivery's, or the one picked.
  const kind = product ? delivery?.transport : selection?.id;
  const spec = kind && !isBuiltin ? catalog?.sinks[kind] : undefined;

  const reset = () => {
    setStep("select");
    setSelection(null);
    setDeliveryId("");
    setError(null);
    setLoading(false);
    setQuery("");
    setSink(emptySink());
    setBuiltin(emptyBuiltin());
  };

  const handleClose = () => {
    reset();
    onClose();
  };

  const configure = (p?: SinkProduct, d?: SinkDelivery) => {
    setSink(fromDelivery(p, d));
    setError(null);
    setStep("configure");
  };

  const handleNext = () => {
    if (!selection) return setError(`Pick a product or a sink type`);
    if (step === "select" && product) {
      if (product.deliveries.length > 1) {
        setDeliveryId(product.deliveries.some((d) => d.id === deliveryId) ? deliveryId : product.deliveries[0].id);
        setError(null);
        setStep("delivery");
        return;
      }
      setDeliveryId(product.deliveries[0].id);
      return configure(product, product.deliveries[0]);
    }
    if (step === "delivery") return configure(product, delivery);
    configure();
  };

  const handleBack = () => {
    setError(null);
    setStep(step === "configure" && product && product.deliveries.length > 1 ? "delivery" : "select");
  };

  const handleSubmit = async () => {
    try {
      setLoading(true);
      setError(null);
      let body: Record<string, unknown>;
      if (isBuiltin && selection?.id === "local_file") {
        if (!builtin.local_file.path.trim()) throw new Error("Path is required");
        body = { path: builtin.local_file.path.trim() };
      } else if (isBuiltin && selection?.id === "clickhouse") {
        if (!builtin.clickhouse.endpoint.trim()) throw new Error("Endpoint is required");
        body = dropEmpty(builtin.clickhouse);
      } else if (spec && catalog && kind) {
        for (const param of delivery?.params ?? []) {
          if (param.required && !sink.params[param.name]?.trim()) throw new Error(`${param.title} is required`);
        }
        body = {
          // The API applies the preset too; sending it keeps the request explicit.
          options: applyPreset(clean(spec.options, sink.options, catalog), delivery?.preset),
          ...(sink.vrl.trim() ? { vrl: sink.vrl } : {}),
          ...(Object.keys(sink.params).length ? { params: sink.params } : {}),
          ...(sink.name.trim() ? { name: sink.name.trim() } : {}),
          ...(product && delivery ? { product: selection!.id, delivery: delivery.id } : {}),
        };
      } else {
        throw new Error(`Invalid ${noun.toLowerCase()} type`);
      }

      const type = isBuiltin ? selection!.id : kind!;
      const response = await fetch(`${process.env.NEXT_PUBLIC_API_URL}/${category}/${encodeURIComponent(type)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!response.ok) {
        throw new Error(`Failed to create ${noun.toLowerCase()}: ${response.status} - ${await response.text()}`);
      }
      const created: { warning?: string } = await response.json().catch(() => ({}));
      if (created.warning) alert(`${noun} saved, with a warning: ${created.warning}`);

      onAdded();
      handleClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
    }
  };

  if (!isOpen) return null;

  const selectedTitle = product?.title ?? sinkTypeLabel(selection?.id ?? "", catalog);
  const heading =
    step === "select"
      ? `Add New ${noun}`
      : step === "delivery"
        ? `How should StrIEM reach ${product?.title}?`
        : `Configure ${selectedTitle}`;

  return (
    <div className="modal-overlay">
      <div className="bg-white rounded-lg shadow-xl max-w-2xl w-full mx-4 max-h-[90vh] overflow-y-auto">
        <div className="p-6">
          <div className="flex justify-between items-center mb-6">
            <div>
              <h2 className="text-2xl font-semibold text-gray-900">{heading}</h2>
              {step === "configure" && product && delivery && (
                <p className="text-sm text-gray-500 mt-1">
                  {delivery.title} · {sinkTypeLabel(delivery.transport, catalog)}
                </p>
              )}
            </div>
            <button onClick={handleClose} className="text-gray-400 hover:text-gray-600 text-2xl" aria-label="Close">
              X
            </button>
          </div>

          {error && <div className="mb-4 p-3 bg-red-50 border border-red-200 rounded-md text-red-700">{error}</div>}

          {step === "select" && (
            <Picker
              category={category}
              catalog={catalog}
              query={query}
              onQuery={setQuery}
              results={results}
              selection={selection}
              onSelect={(s) => {
                setSelection(s);
                setDeliveryId("");
              }}
            />
          )}

          {step === "delivery" && product && (
            <div className="space-y-3">
              {product.deliveries.map((d) => (
                <label
                  key={d.id}
                  className="flex items-start p-4 border border-gray-200 rounded-lg cursor-pointer hover:bg-gray-50"
                >
                  <input
                    type="radio"
                    name="delivery"
                    value={d.id}
                    checked={deliveryId === d.id}
                    onChange={() => setDeliveryId(d.id)}
                    className="input-radio"
                  />
                  <div className="ml-3">
                    <div className="font-medium text-gray-900">
                      {d.title}{" "}
                      <span className="text-xs text-gray-400 font-mono">{sinkTypeLabel(d.transport, catalog)}</span>
                    </div>
                    {d.description && <div className="text-sm text-gray-500">{d.description}</div>}
                  </div>
                </label>
              ))}
            </div>
          )}

          {step === "configure" && spec && catalog && kind && (
            <SinkForm
              category={category}
              kind={kind}
              spec={spec}
              catalog={catalog}
              state={sink}
              onChange={setSink}
              product={product}
              delivery={delivery}
            />
          )}

          {step === "configure" && isBuiltin && selection?.id === "local_file" && (
            <div className="space-y-4">
              <div>
                <label className="input-label">Directory Path *</label>
                <input
                  type="text"
                  value={builtin.local_file.path}
                  onChange={(e) => setBuiltin({ ...builtin, local_file: { path: e.target.value } })}
                  className="input-base"
                  placeholder="/data/storage"
                  required
                />
                <p className="text-sm text-gray-500 mt-2">
                  OCSF events are written here as parquet, and the Explore tab queries this path.
                </p>
              </div>
            </div>
          )}

          {step === "configure" && isBuiltin && selection?.id === "clickhouse" && (
            <ClickhouseForm
              value={builtin.clickhouse}
              onChange={(clickhouse) => setBuiltin({ ...builtin, clickhouse })}
            />
          )}

          <div className="flex justify-end space-x-3 pt-6 mt-6 border-t border-gray-200">
            {step !== "configure" ? (
              <>
                {step === "delivery" && (
                  <button onClick={handleBack} className="btn-tertiary">
                    Back
                  </button>
                )}
                <button onClick={handleClose} className="btn-tertiary">
                  Cancel
                </button>
                <button
                  onClick={handleNext}
                  className="btn-primary"
                  disabled={!selection || (step === "delivery" && !delivery)}
                >
                  Next
                </button>
              </>
            ) : (
              <>
                <button onClick={handleBack} className="btn-tertiary" disabled={loading}>
                  Back
                </button>
                <button onClick={handleClose} className="btn-tertiary" disabled={loading}>
                  Cancel
                </button>
                <button onClick={handleSubmit} className="btn-primary" disabled={loading}>
                  {loading ? "Adding..." : `Add ${noun}`}
                </button>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function ClickhouseForm({
  value,
  onChange,
}: {
  value: BuiltinState["clickhouse"];
  onChange: (value: BuiltinState["clickhouse"]) => void;
}) {
  const input = (key: keyof BuiltinState["clickhouse"], label: string, props: Record<string, unknown> = {}) => (
    <div>
      <label className="input-label">{label}</label>
      <input
        type="text"
        value={value[key]}
        onChange={(e) => onChange({ ...value, [key]: e.target.value })}
        className="input-base"
        {...props}
      />
    </div>
  );
  return (
    <div className="space-y-4">
      {input("endpoint", "Endpoint *", { placeholder: "http://clickhouse:8123", required: true })}
      {input("database", "Database (optional)", { placeholder: "default" })}
      <div className="grid grid-cols-2 gap-4">
        {input("user", "User (optional)")}
        {input("password", "Password (optional)", { type: "password" })}
      </div>
      <p className="text-sm text-gray-500">StrIEM creates the events table when you add the destination.</p>
    </div>
  );
}

interface PickerProps {
  category: SinkCategory;
  catalog: SinkCatalog | null;
  query: string;
  onQuery: (query: string) => void;
  results: ReturnType<typeof searchSinks>;
  selection: Selection;
  onSelect: (selection: Selection) => void;
}

/** The search box and the grouped results: products, StrIEM's own, then sink types. */
function Picker({ category, catalog, query, onQuery, results, selection, onSelect }: PickerProps) {
  const searching = query.trim() !== "";
  const nothing =
    searching && results.products.length + results.builtin.length + results.transports.length === 0;
  const stream = category === "notifications" ? "alerts" : "OCSF events";
  const card = (result: SinkResult) => {
    const checked = selection?.kind === result.kind && selection.id === result.id;
    return (
      <label
        key={`${result.kind}:${result.id}`}
        className={`flex items-start p-3 border rounded-lg cursor-pointer hover:bg-gray-50 ${checked ? "border-blue-400" : "border-gray-200"}`}
      >
        <input
          type="radio"
          name="sinkType"
          value={`${result.kind}:${result.id}`}
          checked={checked}
          onChange={() => onSelect({ kind: result.kind, id: result.id })}
          className="input-radio"
        />
        <div className="ml-3 min-w-0">
          {result.kind === "product" ? (
            <>
              <div className="font-medium text-gray-900">{result.product.title}</div>
              <div className="text-xs text-gray-500">
                {result.product.vendor} · via{" "}
                {[...new Set(result.product.deliveries.map((d) => sinkTypeLabel(d.transport, catalog)))].join(", ")}
              </div>
              {result.product.description && (
                <div className="text-sm text-gray-500 line-clamp-2">{result.product.description}</div>
              )}
            </>
          ) : (
            <>
              <div className="font-medium text-gray-900">
                {result.title}{" "}
                {result.kind === "transport" && <span className="text-xs text-gray-400 font-mono">{result.id}</span>}
              </div>
              <div className="text-sm text-gray-500 line-clamp-2">{result.description}</div>
            </>
          )}
        </div>
      </label>
    );
  };
  const section = (title: string, items: SinkResult[]) =>
    items.length > 0 && (
      <section>
        <h3 className="font-medium text-gray-900 mb-2">{title}</h3>
        <div className="space-y-2">{items.map(card)}</div>
      </section>
    );

  return (
    <div>
      <input
        type="search"
        autoFocus
        value={query}
        onChange={(e) => onQuery(e.target.value)}
        className="input-base"
        placeholder={
          category === "notifications"
            ? 'Search by service or sink type, e.g. "slack", "teams", "http"'
            : 'Search by service or sink type, e.g. "s3", "splunk", "kafka"'
        }
        aria-label={`Search ${category}`}
      />
      {!catalog ? (
        <div className="text-sm text-gray-500 mt-4">Loading {category}...</div>
      ) : nothing ? (
        <div className="text-sm text-gray-500 mt-4">Nothing matches &quot;{query}&quot;.</div>
      ) : (
        <div className="mt-4 space-y-6 max-h-[55vh] overflow-y-auto pr-1">
          {section("StrIEM", results.builtin)}
          {section("Products", results.products)}
          {results.transports.length > 0 &&
            (searching ? (
              section("Sink types", results.transports)
            ) : (
              <details>
                <summary className="cursor-pointer select-none">
                  <span className="font-medium text-gray-900">Sink types ({results.transports.length})</span>
                  <span className="text-sm text-gray-500">
                    {" "}
                    · any Vector sink{catalog.vector_version ? ` (Vector ${catalog.vector_version})` : ""}, sent the{" "}
                    {stream}
                  </span>
                </summary>
                <div className="space-y-2 mt-2">{results.transports.map(card)}</div>
              </details>
            ))}
        </div>
      )}
    </div>
  );
}
