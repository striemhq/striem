"use client";

import { useState } from "react";
import { Catalog, Delivery, Product, SourceSpec, Values, deliveryVrl } from "./catalog";
import { ObjectFields } from "./OptionField";

/** The state that the form edits for a Vector source from the catalog. */
export interface VectorSourceState {
  name: string;
  logsource: { vendor: string; product: string; service: string };
  vrl: string;
  options: Values;
}

export const emptyVectorSource = (): VectorSourceState => ({
  name: "",
  logsource: { vendor: "", product: "", service: "" },
  vrl: "",
  options: {},
});

interface VectorSourceFormProps {
  kind: string;
  spec: SourceSpec;
  catalog: Catalog;
  state: VectorSourceState;
  onChange: (state: VectorSourceState) => void;
  /** The product and delivery this source is for, if the user picked one. */
  product?: Product;
  delivery?: Delivery;
}

/**
 * The form for any Vector source in the catalog: the source's own options,
 * from the catalog, and the parts that every StrIEM source needs (a name, the
 * Sigma logsource, and the VRL that maps the events to OCSF).
 *
 * Basic mode shows the required options and the basic ones (the delivery's
 * list, else the catalog's flags); Advanced shows the rest. A delivery's
 * preset options are never shown, only listed.
 */
export default function VectorSourceForm({ kind, spec, catalog, state, onChange, product, delivery }: VectorSourceFormProps) {
  const [advanced, setAdvanced] = useState(false);
  const mixedOutputs = spec.outputs.some((o) => o !== "logs");
  const preset = Object.entries(delivery?.preset ?? {});
  const hasMapping = !!deliveryVrl(product, delivery);
  const title = product?.title ?? spec.title;
  const setLogsource = (key: keyof VectorSourceState["logsource"], value: string) =>
    onChange({ ...state, logsource: { ...state.logsource, [key]: value } });

  return (
    <div className="space-y-6">
      <div className="text-sm text-gray-600">
        {delivery?.description ?? product?.description ?? spec.description}
        <span className="block text-xs text-gray-400 mt-1 font-mono">Vector source type: {kind}</span>
      </div>

      {mixedOutputs && (
        <div className="p-3 bg-yellow-50 border border-yellow-200 rounded-md text-yellow-800 text-sm">
          This source can also send {spec.outputs.filter((o) => o !== "logs").join(" and ")}. StrIEM normalizes only
          log events to OCSF.
        </div>
      )}

      <div>
        <div className="flex items-center justify-between gap-4 mb-4">
          <h3 className="text-lg font-medium text-gray-900">{spec.title} Settings</h3>
          <button
            type="button"
            className="btn-tertiary text-sm"
            aria-pressed={advanced}
            onClick={() => setAdvanced(!advanced)}
          >
            {advanced ? "Hide advanced" : "Advanced"}
          </button>
        </div>
        <ObjectFields
          schema={spec.options}
          values={state.options}
          onChange={(options) => onChange({ ...state, options })}
          catalog={catalog}
          view={{ advanced, basic: delivery?.basic, hidden: Object.keys(delivery?.preset ?? {}) }}
        />
        {preset.length > 0 && (
          <p className="text-xs text-gray-500 mt-3">
            Set by {product?.title ?? "this product"}:{" "}
            {preset.map(([path, value], i) => (
              <span key={path}>
                {i > 0 && ", "}
                <code className="font-mono">
                  {path} = {JSON.stringify(value)}
                </code>
              </span>
            ))}
          </p>
        )}
      </div>

      <div>
        <h3 className="text-lg font-medium text-gray-900 mb-4">StrIEM</h3>
        <div className="space-y-4">
          <div>
            <label className="input-label">Display Name (optional)</label>
            <input
              type="text"
              value={state.name}
              onChange={(e) => onChange({ ...state, name: e.target.value })}
              className="input-base"
              placeholder={`My ${title} source`}
            />
          </div>
          <div>
            <label className="input-label">OCSF Mapping (VRL) *</label>
            {product && !hasMapping && (
              <div className="mb-2 p-3 bg-yellow-50 border border-yellow-200 rounded-md text-yellow-800 text-sm">
                StrIEM has no OCSF mapping for {product.title} yet. Write or paste the VRL that maps its events to
                OCSF.
              </div>
            )}
            <textarea
              value={state.vrl}
              onChange={(e) => onChange({ ...state, vrl: e.target.value })}
              className="input-base font-mono text-sm min-h-[160px]"
              placeholder={`# Map each event to OCSF. "." is the event from the source.\n.class_uid = 6003\n.time = to_unix_timestamp(now(), unit: "milliseconds")`}
              required
            />
            <p className="text-xs text-gray-500 mt-1">
              The VRL runs on each event after it is tagged with the logsource below.
              {delivery?.pre_vrl && " Before that, the product's own preprocessing runs (for example, to unwrap a batch)."}
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {(["vendor", "product", "service"] as const).map((key) => (
              <div key={key}>
                <label className="input-label capitalize">Logsource {key}</label>
                <input
                  type="text"
                  value={state.logsource[key]}
                  onChange={(e) => setLogsource(key, e.target.value)}
                  className="input-base"
                  placeholder={{ vendor: "e.g. paloalto", product: "e.g. firewall", service: "e.g. traffic" }[key]}
                />
              </div>
            ))}
          </div>
          <p className="text-xs text-gray-500">Optional Sigma logsource metadata, so detections can target these events.</p>
        </div>
      </div>
    </div>
  );
}
