import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Code,
  Group,
  List,
  Modal,
  NumberInput,
  Paper,
  PasswordInput,
  SegmentedControl,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  TagsInput,
  Text,
  Textarea,
  TextInput,
  Tooltip,
} from '@mantine/core';
import {
  IconAlertTriangle,
  IconCircleCheck,
  IconCircleX,
  IconInfoCircle,
  IconPencil,
  IconPlayerPlay,
  IconPlus,
  IconRadar2,
  IconTrash,
} from '@tabler/icons-react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import {
  api,
  isNotImplemented,
  unwrap,
  unwrapVoid,
  type ScanWorker,
  type Scanner,
  type ScannerInput,
  type ScannerTestResult,
  type ScannerType,
} from '../../api/client';
import { qk2, useRepositories, useScanners, useScanWorkers, useSystemInfo } from '../../api/queries';
import { ScannerTypeBadge } from '../../components/badges';
import { CodeBlock } from '../../components/CodeBlock';
import { ConfirmDelete } from '../../components/ConfirmDelete';
import { PageHeader } from '../../components/PageHeader';
import { EmptyState, QueryError, TableSkeleton } from '../../components/states';
import { formatRelative } from '../../lib/format';
import { notifySuccess } from '../../lib/notify';

const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,62}$/;

const TYPE_HELP: Record<ScannerType, string> = {
  trivy: 'Runs the Trivy CLI on the scan workers, optionally against a Trivy server that holds the vulnerability database. Scans every format, including Docker images and OS packages.',
  grype: 'Runs the Grype CLI on the scan workers. Scans every format, including Docker images and OS packages.',
  webhook: 'Sends scan requests to your own HTTP service, which reports findings back asynchronously.',
  metadefender:
    'Sends the files of each package to OPSWAT MetaDefender Core for multi-engine malware analysis. Docker images are sent layer by layer. Files it already analysed with the same rule are matched by hash and not uploaded again.',
  clamav:
    'Sends the files of each package to ClamAV through a clamav-rest service. Docker images are sent layer by layer, each scanned on its own. A file already scanned with the current signatures is not sent again.',
};

function ClamAVHelp() {
  return (
    <Alert variant="light" color="blue" icon={<IconInfoCircle size={18} />} title="How ClamAV scanning works" p="sm" styles={{ body: { minWidth: 0 } }}>
      <List size="xs" spacing={4} styles={{ item: { whiteSpace: 'normal' }, itemWrapper: { display: 'inline' } }}>
        <List.Item>
          Every file of a component (except derived files such as PyPI <Code>.metadata</Code>), and every layer of a Docker
          image, is posted on its own to the service's <Code>/v2/scan</Code> and streamed to clamd, which unpacks archives
          and compressed layers.
        </List.Item>
        <List.Item>
          Detections become findings named after the signature: <Code>MALWARE:</Code>, <Code>PUA:</Code> (high),{' '}
          <Code>SUSPICIOUS:</Code> for heuristics, and <Code>BLOCKED:</Code> when a file exceeded clamd's limits (with
          AlertExceedsMax, which the Helm chart turns on). Waivers for all vulnerabilities (<Code>*</Code>) never cover
          them.
        </List.Item>
        <List.Item>
          A file larger than the service's <Code>MAX_FILE_SIZE</Code> fails the scan. Raise it (at most 2000M) for large
          image layers, and set <b>Max file size</b> to match so oversized files fail without being sent.
        </List.Item>
        <List.Item>
          Set <b>Max signature age</b> (e.g. 48 hours) so scans fail while the service's signatures are out of date, for
          example when freshclam can't reach its mirror. The test shows the signatures' age.
        </List.Item>
        <List.Item>
          Turn on <b>Block when a scan fails</b> to keep files blocked while ClamAV is unavailable, and <b>Hold downloads</b>{' '}
          so clients wait for the verdict.
        </List.Item>
      </List>
    </Alert>
  );
}

function MetaDefenderHelp() {
  return (
    <Alert variant="light" color="blue" icon={<IconInfoCircle size={18} />} title="How MetaDefender scanning works" p="sm" styles={{ body: { minWidth: 0 } }}>
      <List size="xs" spacing={4} styles={{ item: { whiteSpace: 'normal' }, itemWrapper: { display: 'inline' } }}>
        <List.Item>
          Every file of a component (except derived files such as PyPI <Code>.metadata</Code> and Helm <Code>.prov</Code>) is
          uploaded to <Code>POST /file</Code> and polled until the analysis finishes.
        </List.Item>
        <List.Item>
          Files the rule blocks become critical findings: <Code>MALWARE:</Code>, <Code>SUSPICIOUS:</Code> and{' '}
          <Code>PUA:</Code> with the threat name, or <Code>BLOCKED:</Code> with the reason (for example an encrypted
          archive). Waivers for all vulnerabilities (<Code>*</Code>) never cover them.
        </List.Item>
        <List.Item>
          In repositories using this scanner a component stays pending until every selected scanner has reported. Turn on{' '}
          <b>Block when a scan fails</b> to keep files blocked while MetaDefender is unavailable, and <b>Hold downloads</b>{' '}
          so clients wait for the verdict.
        </List.Item>
      </List>
    </Alert>
  );
}

function WebhookHelp() {
  const { data: info } = useSystemInfo();
  const base = (info?.baseUrl || window.location.origin).replace(/\/+$/, '');
  return (
    <Alert variant="light" color="blue" icon={<IconInfoCircle size={18} />} title="Webhook protocol" p="sm" styles={{ body: { minWidth: 0 } }}>
      <Stack gap={6}>
        <List size="xs" spacing={4} type="ordered">
          <List.Item>
            For each scan job, Entrepot <b>POSTs</b> JSON to the URL with <Code>X-Entrepot-Event: scan</Code> (the Test
            button sends <Code>ping</Code>). With a secret, the body is signed:{' '}
            <Code>X-Entrepot-Signature: sha256=&lt;hex HMAC-SHA256 of body&gt;</Code>. Answer with any 2xx.
          </List.Item>
          <List.Item>
            The service downloads <Code>artifactUrl</Code> (the package file, or an OCI image layout tar when{' '}
            <Code>target</Code> is <Code>image</Code>).
          </List.Item>
          <List.Item>
            Before <Code>expiresAt</Code> it POSTs the results to <Code>callbackUrl</Code> with{' '}
            <Code>Authorization: Bearer &lt;token&gt;</Code>: native findings, a SARIF 2.1 log or a CycloneDX document, or an
            error.
          </List.Item>
        </List>
        <CodeBlock
          title="Request"
          code={`{\n  "type": "scan", "jobId": "…", "scanner": "my-scanner", "repository": "npm-internal",\n  "target": "package",\n  "component": { "id": "…", "name": "lodash", "version": "4.17.20", "format": "npm",\n                 "purl": "pkg:npm/lodash@4.17.20" },\n  "artifactUrl": "${base}/api/v1/scan-jobs/…/artifact?token=…",\n  "callbackUrl": "${base}/api/v1/scan-jobs/…/result",\n  "token": "…", "expiresAt": "2026-01-01T12:15:00Z"\n}`}
        />
        <CodeBlock
          title="Callback"
          code={`{\n  "format": "entrepot",\n  "findings": [{\n    "vulnId": "CVE-2021-23337", "severity": "high",\n    "package": "lodash", "installedVersion": "4.17.20", "fixedVersion": "4.17.21",\n    "title": "Command injection",\n    "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"\n  }]\n}`}
        />
        <Text size="xs" c="dimmed">
          Use <Code>{'{"format":"sarif","document":{…}}'}</Code> or <Code>{'{"format":"cyclonedx","document":{…}}'}</Code> to
          send a scanner's own output, <Code>{'{"error":"…"}'}</Code> to report a failure, or{' '}
          <Code>{'{"unsupported":true}'}</Code> when the artifact type cannot be scanned.
        </Text>
      </Stack>
    </Alert>
  );
}

type Form = {
  name: string;
  type: ScannerType;
  enabled: boolean;
  rescanIntervalHours: number | '';
  binary: string;
  serverUrl: string;
  serverToken: string;
  timeoutSeconds: number | '';
  extraArgs: string[];
  url: string;
  secret: string;
  apiKey: string;
  rule: string;
  concurrency: number | '';
  hashLookup: boolean;
  sendMetadata: boolean;
  maxResultAgeHours: number | '';
  webUrl: string;
  caCertificate: string;
  maxFileSizeMb: number | '';
  maxSignatureAgeHours: number | '';
  testUrl: string;
  testMethod: 'GET' | 'POST';
  testStatus: number | '';
  versionPath: string;
};

function initial(s: Scanner | null): Form {
  const t = s?.type ?? 'trivy';
  const cfg = s ? (t === 'trivy' ? s.trivy : t === 'grype' ? s.grype : undefined) : undefined;
  return {
    name: s?.name ?? '',
    type: t,
    enabled: s?.enabled ?? true,
    rescanIntervalHours: s?.rescanIntervalHours ?? 24,
    binary: cfg?.binary ?? '',
    serverUrl: s?.trivy?.serverUrl ?? '',
    serverToken: '',
    timeoutSeconds:
      (t === 'webhook'
        ? s?.webhook?.timeoutSeconds
        : t === 'metadefender'
          ? s?.metadefender?.timeoutSeconds
          : t === 'clamav'
            ? s?.clamav?.timeoutSeconds
            : cfg?.timeoutSeconds) ?? '',
    extraArgs: cfg?.extraArgs ?? [],
    url: (t === 'metadefender' ? s?.metadefender?.url : t === 'clamav' ? s?.clamav?.url : s?.webhook?.url) ?? '',
    secret: '',
    apiKey: '',
    rule: s?.metadefender?.rule ?? '',
    concurrency: s?.metadefender?.concurrency ?? s?.clamav?.concurrency ?? '',
    hashLookup: s?.metadefender?.hashLookup ?? true,
    sendMetadata: s?.metadefender?.sendMetadata ?? true,
    maxResultAgeHours: s?.metadefender?.maxResultAgeHours ?? '',
    webUrl: s?.metadefender?.webUrl ?? '',
    caCertificate: s?.metadefender?.caCertificate ?? s?.clamav?.caCertificate ?? '',
    maxFileSizeMb: s?.clamav?.maxFileSizeMb ?? '',
    maxSignatureAgeHours: s?.clamav?.maxSignatureAgeHours ?? '',
    testUrl: s?.webhook?.test?.url ?? '',
    testMethod: s?.webhook?.test?.method ?? 'GET',
    testStatus: s?.webhook?.test?.expectedStatus ?? '',
    versionPath: s?.webhook?.test?.versionPath ?? '',
  };
}

function toInput(f: Form): ScannerInput {
  const timeout = f.timeoutSeconds === '' ? undefined : f.timeoutSeconds;
  const input: ScannerInput = {
    name: f.name.trim(),
    type: f.type,
    enabled: f.enabled,
    rescanIntervalHours: f.rescanIntervalHours === '' ? 0 : f.rescanIntervalHours,
  };
  if (f.type === 'trivy') {
    input.trivy = {
      binary: f.binary.trim() || undefined,
      serverUrl: f.serverUrl.trim() || undefined,
      serverToken: f.serverToken || undefined,
      timeoutSeconds: timeout,
      extraArgs: f.extraArgs,
    };
  } else if (f.type === 'grype') {
    input.grype = { binary: f.binary.trim() || undefined, timeoutSeconds: timeout, extraArgs: f.extraArgs };
  } else if (f.type === 'metadefender') {
    input.metadefender = {
      url: f.url.trim(),
      apiKey: f.apiKey || undefined,
      rule: f.rule.trim() || undefined,
      timeoutSeconds: timeout,
      concurrency: f.concurrency === '' ? undefined : f.concurrency,
      hashLookup: f.hashLookup,
      sendMetadata: f.sendMetadata,
      maxResultAgeHours: f.maxResultAgeHours === '' ? undefined : f.maxResultAgeHours,
      webUrl: f.webUrl.trim() || undefined,
      caCertificate: f.caCertificate.trim() || undefined,
    };
  } else if (f.type === 'clamav') {
    input.clamav = {
      url: f.url.trim(),
      timeoutSeconds: timeout,
      concurrency: f.concurrency === '' ? undefined : f.concurrency,
      maxFileSizeMb: f.maxFileSizeMb === '' ? undefined : f.maxFileSizeMb,
      maxSignatureAgeHours: f.maxSignatureAgeHours === '' ? undefined : f.maxSignatureAgeHours,
      caCertificate: f.caCertificate.trim() || undefined,
    };
  } else {
    const test = {
      url: f.testUrl.trim() || undefined,
      method: f.testMethod,
      expectedStatus: f.testStatus === '' ? undefined : f.testStatus,
      versionPath: f.versionPath.trim() || undefined,
    };
    const hasTest = !!(test.url || test.expectedStatus || test.versionPath);
    input.webhook = { url: f.url.trim(), secret: f.secret || undefined, timeoutSeconds: timeout, test: hasTest ? test : undefined };
  }
  return input;
}

function ScannerModal({ scanner, onClose }: { scanner: Scanner | null; onClose: () => void }) {
  const editing = !!scanner;
  const qc = useQueryClient();
  const [f, setF] = useState<Form>(() => initial(scanner));
  const set = <K extends keyof Form>(k: K, v: Form[K]) => setF((p) => ({ ...p, [k]: v }));
  const [touched, setTouched] = useState(false);

  const save = useMutation({
    mutationFn: (body: ScannerInput) =>
      editing
        ? unwrap(api.PUT('/scanners/{name}', { params: { path: { name: body.name } }, body }))
        : unwrap(api.POST('/scanners', { body })),
    onSuccess: (s) => {
      qc.invalidateQueries({ queryKey: qk2.scanners });
      // Workers check a changed CLI scanner at once; show their versions.
      setTimeout(() => qc.invalidateQueries({ queryKey: qk2.scanWorkers }), 1500);
      notifySuccess(`Scanner ${s.name} saved`);
      onClose();
    },
  });

  const fileScanner = f.type === 'metadefender' || f.type === 'clamav';
  const errors = {
    name: !NAME_RE.test(f.name) ? "Lowercase letters, digits, '.', '_' and '-'" : null,
    url: (f.type === 'webhook' || fileScanner) && !/^https?:\/\/.+/.test(f.url.trim()) ? 'An http(s) URL is required' : null,
    webUrl: f.type === 'metadefender' && f.webUrl.trim() && !/^https?:\/\/.+/.test(f.webUrl.trim()) ? 'Must be an http(s) URL' : null,
    serverUrl: f.type === 'trivy' && f.serverUrl.trim() && !/^https?:\/\/.+/.test(f.serverUrl.trim()) ? 'Must be an http(s) URL' : null,
  };
  const valid = Object.values(errors).every((e) => !e);
  const err = (k: keyof typeof errors) => (touched ? errors[k] : null);
  const keep = editing ? 'Leave blank to keep the stored value' : undefined;

  return (
    <Modal
      opened
      onClose={onClose}
      title={<Text fw={600}>{editing ? `Edit scanner ${scanner.name}` : 'Add scanner'}</Text>}
      size="xl"
      centered
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setTouched(true);
          if (valid) save.mutate(toInput(f));
        }}
      >
        <Stack>
          <div>
            <Text size="sm" fw={500} mb={4}>
              Type
            </Text>
            <SegmentedControl
              fullWidth
              value={f.type}
              onChange={(v) => set('type', v as ScannerType)}
              disabled={editing}
              data={[
                { value: 'trivy', label: 'Trivy' },
                { value: 'grype', label: 'Grype' },
                { value: 'webhook', label: 'Webhook' },
                { value: 'metadefender', label: 'MetaDefender' },
                { value: 'clamav', label: 'ClamAV' },
              ]}
            />
            <Text size="xs" c="dimmed" mt={6}>
              {TYPE_HELP[f.type]}
            </Text>
          </div>
          <TextInput
            label="Name"
            description="Referenced by repositories' scan settings"
            placeholder={f.type}
            value={f.name}
            onChange={(e) => set('name', e.currentTarget.value.toLowerCase())}
            disabled={editing}
            error={err('name')}
            required
            data-autofocus
          />

          {f.type === 'trivy' && (
            <SimpleGrid cols={{ base: 1, sm: 2 }}>
              <TextInput
                label="Server URL"
                description="Client/server mode (recommended): one shared vulnerability DB"
                placeholder="http://trivy.security.svc:4954"
                value={f.serverUrl}
                onChange={(e) => set('serverUrl', e.currentTarget.value)}
                error={err('serverUrl')}
              />
              <PasswordInput
                label="Server token"
                description={keep ?? 'Optional; sent as the Trivy-Token header'}
                placeholder={editing ? '••••••••' : undefined}
                value={f.serverToken}
                onChange={(e) => set('serverToken', e.currentTarget.value)}
                autoComplete="new-password"
              />
            </SimpleGrid>
          )}
          {f.type === 'webhook' && (
            <SimpleGrid cols={{ base: 1, sm: 2 }}>
              <TextInput
                label="URL"
                description="Receives scan requests"
                placeholder="https://scanner.example.com/entrepot"
                value={f.url}
                onChange={(e) => set('url', e.currentTarget.value)}
                error={err('url')}
                required
              />
              <PasswordInput
                label="Secret"
                description={keep ?? 'HMAC-SHA256 key for X-Entrepot-Signature (recommended)'}
                placeholder={editing ? '••••••••' : undefined}
                value={f.secret}
                onChange={(e) => set('secret', e.currentTarget.value)}
                autoComplete="new-password"
              />
            </SimpleGrid>
          )}
          {f.type === 'metadefender' && (
            <>
              <SimpleGrid cols={{ base: 1, sm: 2 }}>
                <TextInput
                  label="URL"
                  description="MetaDefender Core REST API"
                  placeholder="https://metadefender.example.com:8008"
                  value={f.url}
                  onChange={(e) => set('url', e.currentTarget.value)}
                  error={err('url')}
                  required
                />
                <PasswordInput
                  label="API key"
                  description={editing ? 'Leave blank to keep the stored key (kept only while the URL is unchanged)' : 'Sent in the apikey header, if your server requires one'}
                  placeholder={editing ? '••••••••' : undefined}
                  value={f.apiKey}
                  onChange={(e) => set('apiKey', e.currentTarget.value)}
                  autoComplete="new-password"
                />
                <TextInput
                  label="Rule"
                  description="Workflow rule to process files with; blank for the server default"
                  placeholder="File process"
                  value={f.rule}
                  onChange={(e) => set('rule', e.currentTarget.value)}
                />
                <TextInput
                  label="Report link"
                  description={
                    <>
                      Where people open MetaDefender's report (as their browser reaches the console);{' '}
                      <Code fz={11}>{'{dataId}'}</Code> is replaced
                    </>
                  }
                  placeholder="https://metadefender.example.com:8008/#/public/process/dataId/{dataId}"
                  value={f.webUrl}
                  onChange={(e) => set('webUrl', e.currentTarget.value)}
                  error={err('webUrl')}
                />
              </SimpleGrid>
              <SimpleGrid cols={{ base: 1, sm: 3 }}>
                <NumberInput
                  label="Concurrency"
                  description="Files of a component analysed at once (default 4)"
                  placeholder="4"
                  min={1}
                  max={32}
                  value={f.concurrency}
                  onChange={(v) => set('concurrency', typeof v === 'number' ? v : '')}
                />
                <NumberInput
                  label="Reuse results for (hours)"
                  description="Earlier analyses found by hash (default 24)"
                  placeholder="24"
                  min={1}
                  value={f.maxResultAgeHours}
                  onChange={(v) => set('maxResultAgeHours', typeof v === 'number' ? v : '')}
                  disabled={!f.hashLookup}
                />
                <Switch
                  mt="lg"
                  label="Hash lookup"
                  description="Skip uploading files analysed before with the same rule and current definitions"
                  checked={f.hashLookup}
                  onChange={(e) => set('hashLookup', e.currentTarget.checked)}
                />
                <Switch
                  mt="lg"
                  label="Send metadata"
                  description="Tell MetaDefender which component each uploaded file belongs to"
                  checked={f.sendMetadata}
                  onChange={(e) => set('sendMetadata', e.currentTarget.checked)}
                />
              </SimpleGrid>
              <Textarea
                label="CA certificate"
                description="PEM certificates to trust for the URL, if it uses an internal CA"
                placeholder="-----BEGIN CERTIFICATE-----"
                autosize
                minRows={2}
                maxRows={6}
                value={f.caCertificate}
                onChange={(e) => set('caCertificate', e.currentTarget.value)}
                styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 12 } }}
              />
            </>
          )}
          {f.type === 'clamav' && (
            <>
              <SimpleGrid cols={{ base: 1, sm: 2 }}>
                <TextInput
                  label="URL"
                  description="clamav-rest service"
                  placeholder="http://clamav:9000"
                  value={f.url}
                  onChange={(e) => set('url', e.currentTarget.value)}
                  error={err('url')}
                  required
                />
                <NumberInput
                  label="Concurrency"
                  description="Files of a component scanned at once (default 2)"
                  placeholder="2"
                  min={1}
                  max={16}
                  value={f.concurrency}
                  onChange={(v) => set('concurrency', typeof v === 'number' ? v : '')}
                />
                <NumberInput
                  label="Max file size (MB)"
                  description="The service's MAX_FILE_SIZE; larger files fail without being sent"
                  placeholder="no limit"
                  min={0}
                  max={4096}
                  value={f.maxFileSizeMb}
                  onChange={(v) => set('maxFileSizeMb', typeof v === 'number' ? v : '')}
                />
                <NumberInput
                  label="Max signature age (hours)"
                  description="Scans fail while the signatures are older, e.g. 48"
                  placeholder="no limit"
                  min={0}
                  max={8760}
                  value={f.maxSignatureAgeHours}
                  onChange={(v) => set('maxSignatureAgeHours', typeof v === 'number' ? v : '')}
                />
              </SimpleGrid>
              <Textarea
                label="CA certificate"
                description="PEM certificates to trust for the URL, if it uses HTTPS with an internal CA"
                placeholder="-----BEGIN CERTIFICATE-----"
                autosize
                minRows={2}
                maxRows={6}
                value={f.caCertificate}
                onChange={(e) => set('caCertificate', e.currentTarget.value)}
                styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 12 } }}
              />
            </>
          )}
          <SimpleGrid cols={{ base: 1, sm: f.type === 'webhook' || fileScanner ? 2 : 3 }}>
            {f.type !== 'webhook' && !fileScanner && (
              <TextInput
                label="Binary"
                description={`Path to the CLI (default "${f.type}")`}
                placeholder={f.type}
                value={f.binary}
                onChange={(e) => set('binary', e.currentTarget.value)}
              />
            )}
            <NumberInput
              label="Timeout (seconds)"
              description={
                f.type === 'webhook'
                  ? 'Time allowed for the callback (default 900)'
                  : fileScanner
                    ? 'Per component, all files (default 600)'
                    : 'Per scan'
              }
              placeholder={f.type === 'webhook' ? '900' : fileScanner ? '600' : '300'}
              min={1}
              value={f.timeoutSeconds}
              onChange={(v) => set('timeoutSeconds', typeof v === 'number' ? v : '')}
            />
            <NumberInput
              label="Rescan interval (hours)"
              description="Re-scan components for new vulnerabilities; 0 = never"
              min={0}
              value={f.rescanIntervalHours}
              onChange={(v) => set('rescanIntervalHours', typeof v === 'number' ? v : '')}
            />
          </SimpleGrid>
          {f.type !== 'webhook' && !fileScanner && (
            <TagsInput
              label="Extra arguments"
              description={
                f.type === 'trivy' ? (
                  <>
                    Appended to the command line, e.g. <Code fz={11}>--ignore-unfixed</Code>, <Code fz={11}>--skip-db-update</Code>
                  </>
                ) : (
                  <>
                    Appended to the command line, e.g. <Code fz={11}>--only-fixed</Code>
                  </>
                )
              }
              placeholder="Type an argument and press Enter"
              value={f.extraArgs}
              onChange={(v) => set('extraArgs', v)}
              styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
            />
          )}
          {f.type === 'webhook' && (
            <SimpleGrid cols={{ base: 1, sm: 2 }}>
              <TextInput
                label="Test URL"
                description="Health or status endpoint for the Test button (default: the URL above)"
                placeholder="https://scanner.example.com/status"
                value={f.testUrl}
                onChange={(e) => set('testUrl', e.currentTarget.value)}
              />
              <TextInput
                label="Version path"
                description="Where the version is in the JSON reply"
                placeholder="$.version"
                value={f.versionPath}
                onChange={(e) => set('versionPath', e.currentTarget.value)}
              />
              <SegmentedControl
                data={['GET', 'POST']}
                value={f.testMethod}
                onChange={(v) => set('testMethod', v as 'GET' | 'POST')}
              />
              <NumberInput
                label="Expected status"
                description="Default: any 2xx"
                min={100}
                max={599}
                value={f.testStatus}
                onChange={(v) => set('testStatus', typeof v === 'number' ? v : '')}
              />
            </SimpleGrid>
          )}
          <Switch
            label="Enabled"
            description="Disabled scanners are skipped; their previous results are kept"
            checked={f.enabled}
            onChange={(e) => set('enabled', e.currentTarget.checked)}
          />
          {f.type === 'webhook' && <WebhookHelp />}
          {f.type === 'metadefender' && <MetaDefenderHelp />}
          {f.type === 'clamav' && <ClamAVHelp />}
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" loading={save.isPending}>
              {editing ? 'Save' : 'Add scanner'}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

function target(s: Scanner): string {
  if (s.type === 'webhook') return s.webhook?.url ?? '';
  if (s.type === 'metadefender') return [s.metadefender?.url, s.metadefender?.rule].filter(Boolean).join(' · ');
  if (s.type === 'clamav') return s.clamav?.url ?? '';
  if (s.type === 'trivy') return s.trivy?.serverUrl || s.trivy?.binary || 'trivy';
  return s.grype?.binary || 'grype';
}

function TestResult({ r }: { r?: ScannerTestResult | 'pending' }) {
  if (!r) return null;
  if (r === 'pending') {
    return (
      <Badge variant="light" color="blue" tt="none" radius="sm">
        testing…
      </Badge>
    );
  }
  return (
    <Stack gap={2} maw={240}>
    <Tooltip label={r.message} multiline maw={420} withArrow>
      <Badge
        variant="light"
        color={r.ok ? 'teal' : 'red'}
        leftSection={r.ok ? <IconCircleCheck size={12} /> : <IconCircleX size={12} />}
        tt="none"
        radius="sm"
        style={{ maxWidth: 220 }}
      >
        {r.ok ? (r.version ? `OK · ${r.version}` : 'OK') : 'Failed'}
      </Badge>
    </Tooltip>
      {!r.ok && r.message && (
        <Text size="xs" c="dimmed" lineClamp={2} title={r.message}>
          {r.message}
        </Text>
      )}
    </Stack>
  );
}

const CLI_TYPES: ScannerType[] = ['trivy', 'grype'];

function plural(n: number, what: string) {
  return `${n} ${what}${n === 1 ? '' : 's'}`;
}

function takes(w: ScanWorker, type: ScannerType) {
  return !w.scannerTypes || w.scannerTypes.includes(type);
}

// The scan workers that take a scanner's jobs and, for CLI scanners, the
// versions they found.
function WorkersCell({ s, workers }: { s: Scanner; workers?: ScanWorker[] }) {
  if (!workers) {
    return (
      <Text size="sm" c="dimmed">
        —
      </Text>
    );
  }
  const takers = workers.filter((w) => takes(w, s.type));
  if (takers.length === 0) {
    return (
      <Tooltip
        label={`No running scan worker takes ${s.type} jobs, so scans with ${s.name} stay queued. Run a scan worker whose scan.scannerTypes include ${s.type} (in Helm, a worker pool).`}
        multiline
        maw={360}
        withArrow
      >
        <Badge variant="light" color="orange" tt="none" radius="sm" leftSection={<IconAlertTriangle size={12} />}>
          No worker
        </Badge>
      </Tooltip>
    );
  }
  if (!CLI_TYPES.includes(s.type)) {
    return <Text size="sm">{plural(takers.length, 'worker')}</Text>;
  }
  const probes = takers.map((w) => ({ host: w.host, p: w.scanners.find((x) => x.name === s.name) }));
  const versions = [...new Set(probes.flatMap(({ p }) => (p?.version && !p.error ? [p.version] : [])))].sort();
  const failed = probes.filter(({ p }) => p?.error);
  return (
    <Stack gap={0}>
      <Text size="sm">
        {plural(takers.length, 'worker')}
        {versions.length > 0 && ` · ${versions.join(', ')}`}
      </Text>
      {failed.length > 0 && (
        <Tooltip
          label={failed.map(({ host, p }) => `${host}: ${p?.error}`).join('\n')}
          multiline
          maw={420}
          withArrow
          style={{ whiteSpace: 'pre-line' }}
        >
          <Text size="xs" c="red">
            fails on {plural(failed.length, 'worker')}
          </Text>
        </Tooltip>
      )}
    </Stack>
  );
}

// The processes running scan workers: what they take and which scanner
// versions they run.
function ScanWorkersSection({ workers, scanners }: { workers: ScanWorker[]; scanners: Scanner[] }) {
  return (
    <Paper p={0} mt="lg">
      <Stack gap={2} p="md" pb="xs">
        <Text fw={600}>Scan workers</Text>
        <Text size="sm" c="dimmed">
          Processes running scans: the server&apos;s own workers and <Code>entrepot scan-worker</Code> deployments, with the
          scanner types they take and the scanner versions they found. Pin or upgrade a scanner by changing the image of the
          workers that take its type.
        </Text>
      </Stack>
      {workers.length === 0 ? (
        <Alert color="orange" icon={<IconAlertTriangle size={16} />} m="md" mt={0}>
          No scan workers are running{scanners.length > 0 ? ': scans stay queued' : ''}.
        </Alert>
      ) : (
        <Table.ScrollContainer minWidth={760}>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Host</Table.Th>
                <Table.Th>Takes</Table.Th>
                <Table.Th>Scanner versions</Table.Th>
                <Table.Th>Entrepot</Table.Th>
                <Table.Th>Running since</Table.Th>
                <Table.Th>Last seen</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {workers.map((w) => (
                <Table.Tr key={w.id}>
                  <Table.Td>
                    <Text size="sm" ff="monospace">
                      {w.host}
                    </Text>
                    <Text size="xs" c="dimmed">
                      {plural(w.workers, 'concurrent scan')}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    {w.scannerTypes ? (
                      <Group gap={4}>
                        {w.scannerTypes.map((t) => (
                          <ScannerTypeBadge key={t} type={t} />
                        ))}
                      </Group>
                    ) : (
                      <Text size="sm">every type</Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    {w.scanners.length === 0 ? (
                      <Text size="sm" c="dimmed">
                        —
                      </Text>
                    ) : (
                      <Stack gap={0}>
                        {w.scanners.map((p) => (
                          <Text key={p.name} size="sm" c={p.error ? 'red' : undefined} title={p.error ?? p.dbVersion ?? ''}>
                            {p.name} {p.error ? '— fails' : p.version}
                            {p.dbVersion && !p.error && (
                              <Text span size="xs" c="dimmed">
                                {' '}
                                · DB {p.dbVersion}
                              </Text>
                            )}
                          </Text>
                        ))}
                      </Stack>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{w.entrepotVersion || '—'}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{formatRelative(w.startedAt)}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{formatRelative(w.seenAt)}</Text>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}
    </Paper>
  );
}

export default function ScannersPage() {
  const { data, isPending, error, refetch } = useScanners();
  const workers = useScanWorkers(!error);
  const repos = useRepositories();
  const qc = useQueryClient();
  const [editing, setEditing] = useState<Scanner | 'new' | null>(null);
  const [deleting, setDeleting] = useState<Scanner | null>(null);
  const [tests, setTests] = useState<Record<string, ScannerTestResult | 'pending'>>({});

  const del = useMutation({
    mutationFn: (name: string) => unwrapVoid(api.DELETE('/scanners/{name}', { params: { path: { name } } })),
    onSuccess: () => {
      notifySuccess(`Scanner ${deleting?.name} deleted`);
      setDeleting(null);
      qc.invalidateQueries({ queryKey: qk2.scanners });
    },
  });
  const test = useMutation({
    mutationFn: (name: string) => unwrap(api.POST('/scanners/{name}/test', { params: { path: { name } } })),
    onMutate: (name) => setTests((t) => ({ ...t, [name]: 'pending' })),
    onSuccess: (r, name) => {
      setTests((t) => ({ ...t, [name]: r }));
      qc.invalidateQueries({ queryKey: qk2.scanWorkers });
      if (r.ok) notifySuccess(r.message || `Scanner ${name} is reachable`, r.version ? `${name} ${r.version}` : name);
    },
    onError: (_e, name) =>
      setTests((t) => {
        const n = { ...t };
        delete n[name];
        return n;
      }),
  });

  const usedBy = (name: string) => (repos.data ?? []).filter((r) => r.scan?.scanners?.includes(name)).map((r) => r.name);
  const unavailable = isNotImplemented(error);

  return (
    <>
      <PageHeader
        title="Scanners"
        description="Vulnerability scanners that repositories can use to scan their components."
        actions={
          <Button leftSection={<IconPlus size={16} />} onClick={() => setEditing('new')} disabled={unavailable}>
            Add scanner
          </Button>
        }
      />
      <Paper p={0}>
        {error ? (
          <div style={{ padding: 12 }}>
            <QueryError error={error} retry={refetch} feature="Vulnerability scanning" />
          </div>
        ) : isPending ? (
          <TableSkeleton rows={3} cols={5} />
        ) : data.length === 0 ? (
          <EmptyState
            icon={<IconRadar2 size={28} stroke={1.5} />}
            title="No scanners"
            description="Add a Trivy or Grype scanner, MetaDefender Core or ClamAV for malware analysis, or connect your own scanning service with a webhook. Then select it in a repository's scanning settings."
            action={
              <Button leftSection={<IconPlus size={16} />} onClick={() => setEditing('new')}>
                Add scanner
              </Button>
            }
          />
        ) : (
          <Table.ScrollContainer minWidth={880}>
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Type</Table.Th>
                  <Table.Th>Target</Table.Th>
                  <Table.Th>Rescan</Table.Th>
                  <Table.Th>Used by</Table.Th>
                  <Table.Th>Workers</Table.Th>
                  <Table.Th>Test</Table.Th>
                  <Table.Th w={120} />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {data.map((s) => {
                  const used = usedBy(s.name);
                  return (
                    <Table.Tr key={s.name} style={s.enabled ? undefined : { opacity: 0.65 }}>
                      <Table.Td>
                        <Group gap={6} wrap="nowrap">
                          <Text size="sm" fw={600}>
                            {s.name}
                          </Text>
                          {!s.enabled && (
                            <Badge size="xs" variant="outline" color="gray" tt="none">
                              disabled
                            </Badge>
                          )}
                        </Group>
                        <Text size="xs" c="dimmed">
                          updated {formatRelative(s.updatedAt)}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <ScannerTypeBadge type={s.type} />
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" ff="monospace" truncate="end" maw={260} title={target(s)}>
                          {target(s)}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm" c={s.rescanIntervalHours ? undefined : 'dimmed'}>
                          {s.rescanIntervalHours ? `every ${s.rescanIntervalHours} h` : 'never'}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm" c={used.length ? undefined : 'dimmed'} title={used.join(', ')}>
                          {used.length === 0 ? '—' : used.length <= 2 ? used.join(', ') : `${used.length} repositories`}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <WorkersCell s={s} workers={workers.data} />
                      </Table.Td>
                      <Table.Td>
                        <TestResult r={tests[s.name]} />
                      </Table.Td>
                      <Table.Td>
                        <Group gap={2} wrap="nowrap" justify="flex-end">
                          <Tooltip label="Test connection">
                            <ActionIcon
                              variant="subtle"
                              color="teal"
                              onClick={() => test.mutate(s.name)}
                              loading={tests[s.name] === 'pending'}
                              aria-label="Test"
                            >
                              <IconPlayerPlay size={16} />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip label="Edit">
                            <ActionIcon variant="subtle" color="gray" onClick={() => setEditing(s)} aria-label="Edit">
                              <IconPencil size={16} />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip label="Delete">
                            <ActionIcon variant="subtle" color="red" onClick={() => setDeleting(s)} aria-label="Delete">
                              <IconTrash size={16} />
                            </ActionIcon>
                          </Tooltip>
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                  );
                })}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Paper>
      {data && workers.data && <ScanWorkersSection workers={workers.data} scanners={data} />}
      {editing && <ScannerModal scanner={editing === 'new' ? null : editing} onClose={() => setEditing(null)} />}
      <ConfirmDelete
        opened={!!deleting}
        onClose={() => setDeleting(null)}
        onConfirm={() => deleting && del.mutate(deleting.name)}
        loading={del.isPending}
        title="Delete scanner"
        confirmText={deleting?.name}
      >
        Delete scanner <b>{deleting?.name}</b>?
        {deleting && usedBy(deleting.name).length > 0 && (
          <> It is used by {usedBy(deleting.name).join(', ')}; those repositories stop scanning with it.</>
        )}{' '}
        Existing results are removed.
      </ConfirmDelete>
    </>
  );
}
