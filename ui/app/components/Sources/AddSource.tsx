"use client";

import { useEffect, useState } from "react";
import { Catalog, clean, fetchCatalog } from "./catalog";
import VectorSourceForm, { VectorSourceState, emptyVectorSource } from "./VectorSourceForm";

interface SourceType {
  id: string;
  name: string;
  description: string;
}

interface AddSourceModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSourceAdded: () => void;
}

interface AWSCloudTrailConfig {
  auth?: {
    aws_access_key_id?: string;
    aws_secret_access_key?: string;
    assume_role?: string;
  };
  sqs: {
    queue_url: string;
    delete_message: boolean;
    poll_secs: number;
    visibility_timeout_secs: number;
    receive_message_wait_time_secs: number;
  };
  region: string;
  decoding: {
    codec: string;
  };
}

interface OktaConfig {
  domain: string;
  token: string;
  type?: string;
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

const sourceTypes: SourceType[] = [
  {
    id: "aws_cloudtrail",
    name: "AWS CloudTrail",
    description: "Ingest AWS CloudTrail logs from SQS"
  },
  {
    id: "okta",
    name: "Okta",
    description: "Ingest logs from Okta system logs API"
  },
  {
    id: "http",
    name: "HTTP",
    description: "Accept JSON over HTTP with a custom VRL parser"
  }
];

export default function AddSource({ isOpen, onClose, onSourceAdded }: AddSourceModalProps) {
  const [step, setStep] = useState<'select' | 'configure'>('select');
  const [selectedSourceType, setSelectedSourceType] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // The Vector sources from the catalog, after StrIEM's own source types.
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [filter, setFilter] = useState('');
  const [vectorSource, setVectorSource] = useState<VectorSourceState>(emptyVectorSource);
  const vectorSpec = catalog?.sources[selectedSourceType];

  useEffect(() => {
    if (!isOpen || catalog) return;
    fetchCatalog()
      .then(setCatalog)
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load the source catalog'));
  }, [isOpen, catalog]);

  // AWS CloudTrail config state
  const [awsConfig, setAwsConfig] = useState<AWSCloudTrailConfig>({
    sqs: {
      queue_url: '',
      delete_message: true,
      poll_secs: 15,
      visibility_timeout_secs: 300,
      receive_message_wait_time_secs: 0
    },
    region: 'us-east-1',
    decoding: {
      codec: 'json'
    }
  });

  // Okta config state
  const [oktaConfig, setOktaConfig] = useState<OktaConfig>({
    domain: '',
    token: '',
    type: 'okta_system_log'
  });

  const [httpConfig, setHttpConfig] = useState<HttpSourceConfig>({
    name: '',
    vrl: '',
    logsource: {
      vendor: '',
      product: '',
      service: ''
    }
  });

  const resetModal = () => {
    setStep('select');
    setSelectedSourceType('');
    setError(null);
    setLoading(false);
    setFilter('');
    setVectorSource(emptyVectorSource());
    setAwsConfig({
      sqs: {
        queue_url: '',
        delete_message: true,
        poll_secs: 15,
        visibility_timeout_secs: 300,
        receive_message_wait_time_secs: 0
      },
      region: 'us-east-1',
      decoding: {
        codec: 'json'
      }
    });
    setOktaConfig({
      domain: '',
      token: '',
      type: 'okta_system_log'
    });
    setHttpConfig({
      name: '',
      vrl: '',
      logsource: {
        vendor: '',
        product: '',
        service: ''
      }
    });
  };

  const handleClose = () => {
    resetModal();
    onClose();
  };

  const handleNext = () => {
    if (!selectedSourceType) {
      setError('Please select a source type');
      return;
    }
    setError(null);
    setStep('configure');
  };

  const handleBack = () => {
    setStep('select');
    setError(null);
  };

  const handleSubmit = async () => {
    try {
      setLoading(true);
      setError(null);

      let config: any;
      let endpoint: string;

      if (selectedSourceType === 'aws_cloudtrail') {
        if (!awsConfig.sqs.queue_url) {
          throw new Error('Queue URL is required');
        }
        config = awsConfig;
        endpoint = `${process.env.NEXT_PUBLIC_API_URL}/sources/aws_cloudtrail`;
      } else if (selectedSourceType === 'okta') {
        if (!oktaConfig.domain || !oktaConfig.token) {
          throw new Error('Domain and token are required');
        }
        config = oktaConfig;
        endpoint = `${process.env.NEXT_PUBLIC_API_URL}/sources/okta`;
      } else if (selectedSourceType === 'http') {
        if (!httpConfig.vrl.trim()) {
          throw new Error('VRL script is required');
        }

        const filteredLogsource = Object.fromEntries(
          Object.entries(httpConfig.logsource).filter(([, value]) => value.trim() !== '')
        );

        config = {
          vrl: httpConfig.vrl,
          logsource: filteredLogsource,
          ...(httpConfig.name.trim() ? { name: httpConfig.name.trim() } : {})
        };
        endpoint = `${process.env.NEXT_PUBLIC_API_URL}/sources/http`;
      } else if (vectorSpec && catalog) {
        if (!vectorSource.vrl.trim()) {
          throw new Error('The OCSF mapping (VRL) is required');
        }
        const logsource = Object.fromEntries(
          Object.entries(vectorSource.logsource).filter(([, value]) => value.trim() !== '')
        );
        config = {
          vrl: vectorSource.vrl,
          logsource,
          options: clean(vectorSpec.options, vectorSource.options, catalog),
          ...(vectorSource.name.trim() ? { name: vectorSource.name.trim() } : {})
        };
        endpoint = `${process.env.NEXT_PUBLIC_API_URL}/sources/${encodeURIComponent(selectedSourceType)}`;
      } else {
        throw new Error('Invalid source type');
      }

      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(config),
      });

      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`Failed to create source: ${response.status} ${response.statusText} - ${errorText}`);
      }

      let responseJson: any = null;
      try {
        responseJson = await response.json();
      } catch (jsonErr) {
        console.warn('Failed to parse source creation response as JSON', jsonErr);
      }

      if (selectedSourceType === 'http' && responseJson?.ingest_path) {
        alert(`HTTP source created. Send HTTP requests to: ${responseJson.ingest_path}`);
      }

      onSourceAdded();
      handleClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unknown error');
    } finally {
      setLoading(false);
    }
  };

  if (!isOpen) return null;

  return (
    <div className="modal-overlay">
      <div className="bg-white rounded-lg shadow-xl max-w-2xl w-full mx-4 max-h-[90vh] overflow-y-auto">
        <div className="p-6">
          <div className="flex justify-between items-center mb-6">
            <h2 className="text-2xl font-semibold text-gray-900">
              {step === 'select'
                ? 'Add New Source'
                : `Configure ${sourceTypes.find(s => s.id === selectedSourceType)?.name ?? vectorSpec?.title ?? selectedSourceType}`}
            </h2>
            <button
              onClick={handleClose}
              className="text-gray-400 hover:text-gray-600 text-2xl"
            >
              X
            </button>
          </div>

          {error && (
            <div className="mb-4 p-3 bg-red-50 border border-red-200 rounded-md text-red-700">
              {error}
            </div>
          )}

          {step === 'select' && (
            <div>
              <p className="text-gray-600 mb-6">Select the type of source you want to add:</p>
              <div className="space-y-3">
                {sourceTypes.map((sourceType) => (
                  <label
                    key={sourceType.id}
                    className="flex items-start p-4 border border-gray-200 rounded-lg cursor-pointer hover:bg-gray-50"
                  >
                    <input
                      type="radio"
                      name="sourceType"
                      value={sourceType.id}
                      checked={selectedSourceType === sourceType.id}
                      onChange={(e) => setSelectedSourceType(e.target.value)}
                      className="input-radio"
                    />
                    <div className="ml-3">
                      <div className="font-medium text-gray-900">{sourceType.name}</div>
                      <div className="text-sm text-gray-500">{sourceType.description}</div>
                    </div>
                  </label>
                ))}
              </div>

              <div className="mt-8">
                <div className="flex items-end justify-between gap-4 mb-3">
                  <div>
                    <h3 className="font-medium text-gray-900">Vector sources</h3>
                    <p className="text-sm text-gray-500">
                      Any Vector source{catalog?.vector_version ? ` (Vector ${catalog.vector_version})` : ''}, with your own OCSF mapping.
                    </p>
                  </div>
                  <input
                    type="search"
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                    className="input-base max-w-[14rem]"
                    placeholder="Search sources"
                    aria-label="Search Vector sources"
                  />
                </div>
                {!catalog ? (
                  <div className="text-sm text-gray-500">Loading Vector sources...</div>
                ) : (
                  <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                    {Object.entries(catalog.sources)
                      .filter(([kind, spec]) => {
                        const q = filter.trim().toLowerCase();
                        return !q || kind.includes(q) || spec.title.toLowerCase().includes(q);
                      })
                      .map(([kind, spec]) => (
                        <label
                          key={kind}
                          className="flex items-start p-3 border border-gray-200 rounded-lg cursor-pointer hover:bg-gray-50"
                        >
                          <input
                            type="radio"
                            name="sourceType"
                            value={kind}
                            checked={selectedSourceType === kind}
                            onChange={(e) => {
                              setSelectedSourceType(e.target.value);
                              setVectorSource(emptyVectorSource());
                            }}
                            className="input-radio"
                          />
                          <div className="ml-3 min-w-0">
                            <div className="font-medium text-gray-900">
                              {spec.title} <span className="text-xs text-gray-400 font-mono">{kind}</span>
                            </div>
                            <div className="text-sm text-gray-500 line-clamp-2">{spec.description}</div>
                          </div>
                        </label>
                      ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {step === 'configure' && vectorSpec && catalog && (
            <VectorSourceForm
              kind={selectedSourceType}
              spec={vectorSpec}
              catalog={catalog}
              state={vectorSource}
              onChange={setVectorSource}
            />
          )}

          {step === 'configure' && selectedSourceType === 'aws_cloudtrail' && (
            <div className="space-y-6">
              <div>
                <h3 className="text-lg font-medium text-gray-900 mb-4">SQS Configuration</h3>
                <div className="space-y-4">
                  <div>
                    <label className="input-label">
                      Queue URL *
                    </label>
                    <input
                      type="url"
                      value={awsConfig.sqs.queue_url}
                      onChange={(e) => setAwsConfig({
                        ...awsConfig,
                        sqs: { ...awsConfig.sqs, queue_url: e.target.value }
                      })}
                      className="input-base"
                      placeholder="https://sqs.us-east-1.amazonaws.com/123456789012/my-queue"
                      required
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <label className="input-label">
                        Poll Seconds
                      </label>
                      <input
                        type="number"
                        value={awsConfig.sqs.poll_secs}
                        onChange={(e) => setAwsConfig({
                          ...awsConfig,
                          sqs: { ...awsConfig.sqs, poll_secs: parseInt(e.target.value) }
                        })}
                        className="input-base"
                        min="1"
                      />
                    </div>
                    <div>
                      <label className="input-label">
                        Visibility Timeout (seconds)
                      </label>
                      <input
                        type="number"
                        value={awsConfig.sqs.visibility_timeout_secs}
                        onChange={(e) => setAwsConfig({
                          ...awsConfig,
                          sqs: { ...awsConfig.sqs, visibility_timeout_secs: parseInt(e.target.value) }
                        })}
                        className="input-base"
                        min="0"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="flex items-center">
                      <input
                        type="checkbox"
                        checked={awsConfig.sqs.delete_message}
                        onChange={(e) => setAwsConfig({
                          ...awsConfig,
                          sqs: { ...awsConfig.sqs, delete_message: e.target.checked }
                        })}
                        className="input-checkbox"
                      />
                      <span className="form-label-inline">Delete message after processing</span>
                    </label>
                  </div>
                </div>
              </div>

              <div>
                <h3 className="text-lg font-medium text-gray-900 mb-4">AWS Configuration</h3>
                <div className="space-y-4">
                  <div>
                    <label className="input-label">
                      Region *
                    </label>
                    <select
                      value={awsConfig.region}
                      onChange={(e) => setAwsConfig({ ...awsConfig, region: e.target.value })}
                      className="input-select"
                    >
                      <option value="us-east-1">us-east-1</option>
                      <option value="us-east-2">us-east-2</option>
                      <option value="us-west-1">us-west-1</option>
                      <option value="us-west-2">us-west-2</option>
                      <option value="eu-west-1">eu-west-1</option>
                      <option value="eu-central-1">eu-central-1</option>
                      <option value="ap-southeast-1">ap-southeast-1</option>
                    </select>
                  </div>
                  <div>
                    <label className="input-label">
                      AWS Access Key ID (Optional - leave empty to use IAM roles)
                    </label>
                    <input
                      type="text"
                      value={awsConfig.auth?.aws_access_key_id || ''}
                      onChange={(e) => setAwsConfig({
                        ...awsConfig,
                        auth: { ...awsConfig.auth, aws_access_key_id: e.target.value }
                      })}
                      className="input-base"
                    />
                  </div>
                  <div>
                    <label className="input-label">
                      AWS Secret Access Key (Optional)
                    </label>
                    <input
                      type="password"
                      value={awsConfig.auth?.aws_secret_access_key || ''}
                      onChange={(e) => setAwsConfig({
                        ...awsConfig,
                        auth: { ...awsConfig.auth, aws_secret_access_key: e.target.value }
                      })}
                      className="input-base"
                    />
                  </div>
                </div>
              </div>
            </div>
          )}

          {step === 'configure' && selectedSourceType === 'okta' && (
            <div className="space-y-6">
              <div>
                <h3 className="text-lg font-medium text-gray-900 mb-4">Okta Configuration</h3>
                <div className="space-y-4">
                  <div>
                    <label className="input-label">
                      Okta Domain *
                    </label>
                    <input
                      type="text"
                      value={oktaConfig.domain}
                      onChange={(e) => setOktaConfig({ ...oktaConfig, domain: e.target.value })}
                      className="input-base"
                      placeholder="your-domain.okta.com"
                      required
                    />
                  </div>
                  <div>
                    <label className="input-label">
                      API Token *
                    </label>
                    <input
                      type="password"
                      value={oktaConfig.token}
                      onChange={(e) => setOktaConfig({ ...oktaConfig, token: e.target.value })}
                      className="input-base"
                      placeholder="Your Okta API token"
                      required
                    />
                  </div>
                </div>
              </div>
            </div>
          )}

          {step === 'configure' && selectedSourceType === 'http' && (
            <div className="space-y-6">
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
                      placeholder="My custom HTTP source"
                    />
                  </div>
                  <div>
                    <label className="input-label">VRL Script *</label>
                    <textarea
                      value={httpConfig.vrl}
                      onChange={(e) => setHttpConfig({ ...httpConfig, vrl: e.target.value })}
                      className="input-base min-h-[160px]"
                      placeholder="Write a VRL script to transform incoming HTTP payloads"
                      required
                    />
                  </div>
                </div>
              </div>

              <div>
                <h3 className="text-lg font-medium text-gray-900 mb-4">Sigma Logsource (optional)</h3>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div>
                    <label className="input-label">Vendor</label>
                    <input
                      type="text"
                      value={httpConfig.logsource.vendor}
                      onChange={(e) => setHttpConfig({
                        ...httpConfig,
                        logsource: { ...httpConfig.logsource, vendor: e.target.value }
                      })}
                      className="input-base"
                      placeholder="e.g. custom_vendor"
                    />
                  </div>
                  <div>
                    <label className="input-label">Product</label>
                    <input
                      type="text"
                      value={httpConfig.logsource.product}
                      onChange={(e) => setHttpConfig({
                        ...httpConfig,
                        logsource: { ...httpConfig.logsource, product: e.target.value }
                      })}
                      className="input-base"
                      placeholder="e.g. webapp"
                    />
                  </div>
                  <div>
                    <label className="input-label">Service</label>
                    <input
                      type="text"
                      value={httpConfig.logsource.service}
                      onChange={(e) => setHttpConfig({
                        ...httpConfig,
                        logsource: { ...httpConfig.logsource, service: e.target.value }
                      })}
                      className="input-base"
                      placeholder="e.g. auth"
                    />
                  </div>
                </div>
                <p className="text-sm text-gray-500 mt-2">Optional Sigma logsource metadata helps downstream detections classify the events.</p>
              </div>
            </div>
          )}

          <div className="flex justify-end space-x-3 pt-6 mt-6 border-t border-gray-200">
            {step === 'select' ? (
              <>
                <button
                  onClick={handleClose}
                  className="btn-tertiary"
                >
                  Cancel
                </button>
                <button
                  onClick={handleNext}
                  className="btn-primary"
                  disabled={!selectedSourceType}
                >
                  Next
                </button>
              </>
            ) : (
              <>
                <button
                  onClick={handleBack}
                  className="btn-tertiary"
                  disabled={loading}
                >
                  Back
                </button>
                <button
                  onClick={handleClose}
                  className="btn-tertiary"
                  disabled={loading}
                >
                  Cancel
                </button>
                <button
                  onClick={handleSubmit}
                  className="btn-primary"
                  disabled={loading}
                >
                  {loading ? 'Adding...' : 'Add Source'}
                </button>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
