"use client";

import { useEffect, useMemo, useState } from "react";
import {
  Catalog,
  Delivery,
  HTTP_TRANSPORT,
  Product,
  SearchResult,
  applyPreset,
  clean,
  deliveryVrl,
  fetchCatalog,
  fromDelivery,
  search,
  sourceTypeLabel,
} from "./catalog";
import VectorSourceForm, { VectorSourceState, emptyVectorSource } from "./VectorSourceForm";

interface AddSourceModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSourceAdded: () => void;
}

interface HttpSourceConfig {
  name: string;
  vrl: string;
  logsource: {
    vendor: string;
    product: string;
    service: string;
  };
}

type Step = "select" | "delivery" | "configure";
type Selection = { kind: "product" | "transport"; id: string } | null;

const emptyHttp = (): HttpSourceConfig => ({ name: "", vrl: "", logsource: { vendor: "", product: "", service: "" } });

/** Drops the empty logsource fields. */
const logsourceOf = (logsource: Record<string, string>) =>
  Object.fromEntries(Object.entries(logsource).filter(([, value]) => value.trim() !== ""));

export default function AddSource({ isOpen, onClose, onSourceAdded }: AddSourceModalProps) {
  const [step, setStep] = useState<Step>("select");
  const [selection, setSelection] = useState<Selection>(null);
  const [deliveryId, setDeliveryId] = useState<string>("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [query, setQuery] = useState("");
  const [vectorSource, setVectorSource] = useState<VectorSourceState>(emptyVectorSource);
  const [httpConfig, setHttpConfig] = useState<HttpSourceConfig>(emptyHttp);

  useEffect(() => {
    if (!isOpen || catalog) return;
    fetchCatalog()
      .then(setCatalog)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load the source catalog"));
  }, [isOpen, catalog]);

  const results = useMemo(() => (catalog ? search(catalog, query) : { products: [], transports: [] }), [catalog, query]);

  const product: Product | undefined =
    selection?.kind === "product" ? catalog?.products[selection.id] : undefined;
  const delivery: Delivery | undefined = product?.deliveries.find((d) => d.id === deliveryId);
  // The transport the source is made with: the delivery's, or the one picked.
  const transport = product ? delivery?.transport : selection?.id;
  const vectorSpec = transport && transport !== HTTP_TRANSPORT ? catalog?.sources[transport] : undefined;

  const resetModal = () => {
    setStep("select");
    setSelection(null);
    setDeliveryId("");
    setError(null);
    setLoading(false);
    setQuery("");
    setVectorSource(emptyVectorSource());
    setHttpConfig(emptyHttp());
  };

  const handleClose = () => {
    resetModal();
    onClose();
  };

  /** Starts the form for a product's delivery, or a bare transport. */
  const configure = (p: Product | undefined, d: Delivery | undefined) => {
    const start = fromDelivery(p, d);
    setVectorSource(start);
    setHttpConfig({ name: "", vrl: start.vrl, logsource: start.logsource });
    setError(null);
    setStep("configure");
  };

  const handleNext = () => {
    if (!selection) {
      setError("Pick a product or a transport");
      return;
    }
    if (step === "select" && product) {
      if (product.deliveries.length > 1) {
        setDeliveryId(deliveryId && product.deliveries.some((d) => d.id === deliveryId) ? deliveryId : product.deliveries[0].id);
        setError(null);
        setStep("delivery");
        return;
      }
      setDeliveryId(product.deliveries[0].id);
      return configure(product, product.deliveries[0]);
    }
    if (step === "delivery") return configure(product, delivery);
    configure(undefined, undefined);
  };

  const handleBack = () => {
    setError(null);
    setStep(step === "configure" && product && product.deliveries.length > 1 ? "delivery" : "select");
  };

  const handleSubmit = async () => {
    try {
      setLoading(true);
      setError(null);

      const productFields = product && delivery ? { product: selection!.id, delivery: delivery.id } : {};
      let config: Record<string, unknown>;
      let endpoint: string;

      if (transport === HTTP_TRANSPORT) {
        if (!httpConfig.vrl.trim()) {
          throw new Error("The OCSF mapping (VRL) is required");
        }
        config = {
          vrl: httpConfig.vrl,
          logsource: logsourceOf(httpConfig.logsource),
          ...(httpConfig.name.trim() ? { name: httpConfig.name.trim() } : {}),
          ...productFields,
        };
        endpoint = `${process.env.NEXT_PUBLIC_API_URL}/sources/${HTTP_TRANSPORT}`;
      } else if (vectorSpec && catalog && transport) {
        if (!vectorSource.vrl.trim()) {
          throw new Error("The OCSF mapping (VRL) is required");
        }
        config = {
          vrl: vectorSource.vrl,
          logsource: logsourceOf(vectorSource.logsource),
          // The API applies the preset too; sending it keeps the request explicit.
          options: applyPreset(clean(vectorSpec.options, vectorSource.options, catalog), delivery?.preset),
          ...(vectorSource.name.trim() ? { name: vectorSource.name.trim() } : {}),
          ...productFields,
        };
        endpoint = `${process.env.NEXT_PUBLIC_API_URL}/sources/${encodeURIComponent(transport)}`;
      } else {
        throw new Error("Invalid source type");
      }

      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(config),
      });

      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`Failed to create source: ${response.status} ${response.statusText} - ${errorText}`);
      }

      let responseJson: { ingest_path?: string } | null = null;
      try {
        responseJson = await response.json();
      } catch (jsonErr) {
        console.warn("Failed to parse source creation response as JSON", jsonErr);
      }

      if (transport === HTTP_TRANSPORT && responseJson?.ingest_path) {
        alert(`HTTP source created. Send HTTP requests to: ${responseJson.ingest_path}`);
      }

      onSourceAdded();
      handleClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
    }
  };

  if (!isOpen) return null;

  const heading =
    step === "select"
      ? "Add New Source"
      : step === "delivery"
        ? `How does ${product?.title} send its logs?`
        : `Configure ${product?.title ?? sourceTypeLabel(transport ?? "", catalog)}`;

  return (
    <div className="modal-overlay">
      <div className="bg-white rounded-lg shadow-xl max-w-2xl w-full mx-4 max-h-[90vh] overflow-y-auto">
        <div className="p-6">
          <div className="flex justify-between items-center mb-6">
            <div>
              <h2 className="text-2xl font-semibold text-gray-900">{heading}</h2>
              {step === "configure" && product && delivery && (
                <p className="text-sm text-gray-500 mt-1">
                  {delivery.title} · {sourceTypeLabel(delivery.transport, catalog)}
                </p>
              )}
            </div>
            <button onClick={handleClose} className="text-gray-400 hover:text-gray-600 text-2xl" aria-label="Close">
              X
            </button>
          </div>

          {error && (
            <div className="mb-4 p-3 bg-red-50 border border-red-200 rounded-md text-red-700">{error}</div>
          )}

          {step === "select" && (
            <Picker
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
                      <span className="text-xs text-gray-400 font-mono">{sourceTypeLabel(d.transport, catalog)}</span>
                    </div>
                    {d.description && <div className="text-sm text-gray-500">{d.description}</div>}
                  </div>
                </label>
              ))}
            </div>
          )}

          {step === "configure" && vectorSpec && catalog && transport && (
            <VectorSourceForm
              kind={transport}
              spec={vectorSpec}
              catalog={catalog}
              state={vectorSource}
              onChange={setVectorSource}
              product={product}
              delivery={delivery}
            />
          )}

          {step === "configure" && transport === HTTP_TRANSPORT && (
            <div className="space-y-6">
              {delivery?.description && <p className="text-sm text-gray-600">{delivery.description}</p>}
              <div>
                <h3 className="text-lg font-medium text-gray-900 mb-4">HTTP Source</h3>
                <div className="space-y-4">
                  <div>
                    <label className="input-label">Display Name (optional)</label>
                    <input
                      type="text"
                      value={httpConfig.name}
                      onChange={(e) => setHttpConfig({ ...httpConfig, name: e.target.value })}
                      className="input-base"
                      placeholder={`My ${product?.title ?? "HTTP"} source`}
                    />
                  </div>
                  <div>
                    <label className="input-label">OCSF Mapping (VRL) *</label>
                    {product && !deliveryVrl(product, delivery) && (
                      <div className="mb-2 p-3 bg-yellow-50 border border-yellow-200 rounded-md text-yellow-800 text-sm">
                        StrIEM has no OCSF mapping for {product.title} yet. Write or paste the VRL that maps its
                        events to OCSF.
                      </div>
                    )}
                    <textarea
                      value={httpConfig.vrl}
                      onChange={(e) => setHttpConfig({ ...httpConfig, vrl: e.target.value })}
                      className="input-base font-mono text-sm min-h-[160px]"
                      placeholder="Write a VRL script to transform incoming HTTP payloads"
                      required
                    />
                  </div>
                </div>
              </div>

              <div>
                <h3 className="text-lg font-medium text-gray-900 mb-4">Sigma Logsource (optional)</h3>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  {(["vendor", "product", "service"] as const).map((key) => (
                    <div key={key}>
                      <label className="input-label capitalize">{key}</label>
                      <input
                        type="text"
                        value={httpConfig.logsource[key]}
                        onChange={(e) =>
                          setHttpConfig({ ...httpConfig, logsource: { ...httpConfig.logsource, [key]: e.target.value } })
                        }
                        className="input-base"
                        placeholder={{ vendor: "e.g. custom_vendor", product: "e.g. webapp", service: "e.g. auth" }[key]}
                      />
                    </div>
                  ))}
                </div>
                <p className="text-sm text-gray-500 mt-2">
                  Optional Sigma logsource metadata helps downstream detections classify the events.
                </p>
              </div>
            </div>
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
                  {loading ? "Adding..." : "Add Source"}
                </button>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

interface PickerProps {
  catalog: Catalog | null;
  query: string;
  onQuery: (query: string) => void;
  results: { products: SearchResult[]; transports: SearchResult[] };
  selection: Selection;
  onSelect: (selection: Selection) => void;
}

/** The search box and the grouped results: products, then transports. */
function Picker({ catalog, query, onQuery, results, selection, onSelect }: PickerProps) {
  const searching = query.trim() !== "";
  const nothing = searching && results.products.length === 0 && results.transports.length === 0;
  const card = (result: SearchResult) => {
    const value = { kind: result.kind, id: result.id } as const;
    const checked = selection?.kind === result.kind && selection.id === result.id;
    return (
      <label
        key={`${result.kind}:${result.id}`}
        className={`flex items-start p-3 border rounded-lg cursor-pointer hover:bg-gray-50 ${checked ? "border-blue-400" : "border-gray-200"}`}
      >
        <input
          type="radio"
          name="sourceType"
          value={`${result.kind}:${result.id}`}
          checked={checked}
          onChange={() => onSelect(value)}
          className="input-radio"
        />
        <div className="ml-3 min-w-0">
          {result.kind === "product" ? (
            <ProductCard product={result.product} catalog={catalog} />
          ) : (
            <>
              <div className="font-medium text-gray-900">
                {result.title} <span className="text-xs text-gray-400 font-mono">{result.id}</span>
              </div>
              <div className="text-sm text-gray-500 line-clamp-2">{result.description}</div>
            </>
          )}
        </div>
      </label>
    );
  };

  return (
    <div>
      <input
        type="search"
        autoFocus
        value={query}
        onChange={(e) => onQuery(e.target.value)}
        className="input-base"
        placeholder='Search by software or transport, e.g. "aws cloudtrail", "sentinelone", "kafka"'
        aria-label="Search sources"
      />
      {!catalog ? (
        <div className="text-sm text-gray-500 mt-4">Loading sources...</div>
      ) : nothing ? (
        <div className="text-sm text-gray-500 mt-4">
          Nothing matches &quot;{query}&quot;. Pick the transport your logs arrive on (for example syslog, HTTP or S3)
          and bring your own mapping.
        </div>
      ) : (
        <div className="mt-4 space-y-6 max-h-[55vh] overflow-y-auto pr-1">
          {results.products.length > 0 && (
            <section>
              <h3 className="font-medium text-gray-900 mb-2">Products</h3>
              <div className="space-y-2">{results.products.map(card)}</div>
            </section>
          )}
          {results.transports.length > 0 &&
            (searching ? (
              <section>
                <TransportsHeading catalog={catalog} />
                <div className="space-y-2">{results.transports.map(card)}</div>
              </section>
            ) : (
              <details>
                <summary className="cursor-pointer select-none">
                  <span className="font-medium text-gray-900">Transports ({results.transports.length})</span>
                  <span className="text-sm text-gray-500"> · bring your own mapping</span>
                </summary>
                <div className="space-y-2 mt-2">{results.transports.map(card)}</div>
              </details>
            ))}
        </div>
      )}
    </div>
  );
}

function TransportsHeading({ catalog }: { catalog: Catalog }) {
  return (
    <div className="mb-2">
      <h3 className="font-medium text-gray-900">Transports</h3>
      <p className="text-sm text-gray-500">
        Any Vector source{catalog.vector_version ? ` (Vector ${catalog.vector_version})` : ""}, with your own OCSF
        mapping.
      </p>
    </div>
  );
}

function ProductCard({ product, catalog }: { product: Product; catalog: Catalog | null }) {
  const transports = [...new Set(product.deliveries.map((d) => sourceTypeLabel(d.transport, catalog)))];
  const mapped = !!product.vrl || product.deliveries.some((d) => d.vrl);
  return (
    <>
      <div className="font-medium text-gray-900">
        {product.title}
        {mapped ? (
          <span className="ml-2 text-xs px-2 py-0.5 rounded-full bg-green-100 text-green-800 border border-green-200">
            OCSF mapping included
          </span>
        ) : (
          <span className="ml-2 text-xs px-2 py-0.5 rounded-full bg-yellow-50 text-yellow-800 border border-yellow-200">
            Mapping required
          </span>
        )}
      </div>
      <div className="text-xs text-gray-500">
        {product.vendor} · {catalog?.categories?.[product.category] ?? product.category} · via {transports.join(", ")}
      </div>
      {product.description && <div className="text-sm text-gray-500 line-clamp-2">{product.description}</div>}
    </>
  );
}
