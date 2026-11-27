"use client";

import { useState } from "react";
import { Values, applyPreset } from "../Sources/catalog";
import { ObjectFields } from "../Sources/OptionField";
import { SinkCatalog, SinkCategory, SinkDelivery, SinkProduct, SinkSpec, deliveryVrl } from "./catalog";

/** The state that the form edits for a Vector sink from the catalog. */
export interface SinkState {
  name: string;
  vrl: string;
  params: Record<string, string>;
  options: Values;
}

export const emptySink = (): SinkState => ({ name: "", vrl: "", params: {}, options: {} });

/** The starting state for a product's delivery: its VRL and param defaults. */
export function fromDelivery(product?: SinkProduct, delivery?: SinkDelivery): SinkState {
  return {
    name: "",
    vrl: deliveryVrl(product, delivery),
    params: Object.fromEntries((delivery?.params ?? []).map((p) => [p.name, p.default ?? ""])),
    // The preset is hidden, but the fields that depend on it (`auth.token` when
    // `auth.strategy` is preset) need its values to apply.
    options: applyPreset({}, delivery?.preset),
  };
}

interface SinkFormProps {
  category: SinkCategory;
  kind: string;
  spec: SinkSpec;
  catalog: SinkCatalog;
  state: SinkState;
  onChange: (state: SinkState) => void;
  product?: SinkProduct;
  delivery?: SinkDelivery;
}

/**
 * The form for any Vector sink in the catalog, like the source form: the
 * sink's own options (basic, or all with Advanced; a delivery's preset is
 * hidden and listed), the product's params, a name, and the VRL that formats
 * each event before the sink.
 */
export default function SinkForm({ category, kind, spec, catalog, state, onChange, product, delivery }: SinkFormProps) {
  const [advanced, setAdvanced] = useState(false);
  const preset = Object.entries(delivery?.preset ?? {});
  const params = delivery?.params ?? [];
  const title = product?.title ?? spec.title;
  const stream = category === "notifications" ? "alert" : "OCSF event";
  // Show the VRL editor when a product supplies a message format; for a bare
  // sink, it's opt-in.
  const [showVrl, setShowVrl] = useState(!!state.vrl);

  return (
    <div className="space-y-6">
      <div className="text-sm text-gray-600">
        {delivery?.description ?? product?.description ?? spec.description}
        <span className="block text-xs text-gray-400 mt-1 font-mono">Vector sink type: {kind}</span>
      </div>

      {params.length > 0 && (
        <div className="space-y-4">
          {params.map((param) => (
            <div key={param.name}>
              <label className="input-label" htmlFor={`param-${param.name}`}>
                {param.title}
                {param.required && " *"}
              </label>
              <input
                id={`param-${param.name}`}
                type="text"
                value={state.params[param.name] ?? ""}
                onChange={(e) => onChange({ ...state, params: { ...state.params, [param.name]: e.target.value } })}
                className="input-base"
                placeholder={param.default}
                required={param.required}
              />
              {param.description && <p className="text-xs text-gray-500 mt-1">{param.description}</p>}
            </div>
          ))}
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
              placeholder={`My ${title} ${category === "notifications" ? "notification" : "destination"}`}
            />
          </div>
          {showVrl ? (
            <div>
              <label className="input-label">Format (VRL, optional)</label>
              <textarea
                value={state.vrl}
                onChange={(e) => onChange({ ...state, vrl: e.target.value })}
                className="input-base font-mono text-sm min-h-[120px]"
                placeholder={`# Runs on each ${stream} before it is sent. "." is the ${stream}.`}
              />
              <p className="text-xs text-gray-500 mt-1">
                Runs on each {stream} before it is sent. Leave it empty to send the {stream} as it is.
                {params.length > 0 && (
                  <>
                    {" "}
                    <code className="font-mono">{"{{name}}"}</code> is the value of the field above with that name.
                  </>
                )}
              </p>
            </div>
          ) : (
            <button type="button" className="btn-tertiary text-sm" onClick={() => setShowVrl(true)}>
              Add a format step (VRL)
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
