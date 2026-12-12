import { Alert, Button, Chip, Group, Modal, Stack, Text, Textarea } from '@mantine/core';
import { IconAlertTriangle, IconLockOpen } from '@tabler/icons-react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api, unwrap, type ComponentRelease, type ComponentReleaseInput } from '../api/client';
import { qk2 } from '../api/queries';
import { notifySuccess } from '../lib/notify';

const PRESETS: { label: string; days: number | null }[] = [
  { label: '7 days', days: 7 },
  { label: '30 days', days: 30 },
  { label: '90 days', days: 90 },
  { label: 'Never', days: null },
];

/** How a component is named in messages: name@version, image:tag or a raw file's path. */
export function componentRef(c: { name: string; version: string; format?: string }): string {
  if (!c.version) return c.name;
  return c.format === 'docker' ? `${c.name}:${c.version}` : `${c.name}@${c.version}`;
}

/**
 * Release a component (admin): scanning stops blocking its downloads until the release expires or its content
 * changes. Releasing again replaces an earlier release.
 */
export function ReleaseModal({
  component,
  existing,
  onClose,
}: {
  component: { id: string; name: string; version: string; format?: string };
  existing?: ComponentRelease | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [reason, setReason] = useState(existing?.reason ?? '');
  const [days, setDays] = useState<number | null>(7);
  const ref = componentRef(component);

  const save = useMutation({
    mutationFn: (body: ComponentReleaseInput) =>
      unwrap(api.PUT('/components/{id}/release', { params: { path: { id: component.id } }, body })),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: qk2.componentScans(component.id) });
      qc.invalidateQueries({ queryKey: qk2.componentReleases });
      notifySuccess(`${ref} released`);
      onClose();
    },
  });

  const valid = !!reason.trim();

  return (
    <Modal opened onClose={onClose} title={<Text fw={600}>Release {ref}</Text>} size="lg" centered>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (!valid) return;
          save.mutate({
            reason: reason.trim(),
            expiresAt: days === null ? undefined : new Date(Date.now() + days * 86400_000).toISOString(),
          });
        }}
      >
        <Stack>
          <Alert color="orange" variant="light" icon={<IconAlertTriangle size={18} />}>
            <Text size="sm">
              Scanning won't block downloads of <b>{ref}</b> while the release applies, even if it is quarantined, its
              scan failed or it hasn't been scanned yet. Scans still run and their findings are still recorded.
            </Text>
            <Text size="xs" c="dimmed" mt={4}>
              The release covers the current content only: if the content changes it no longer applies. To accept one
              finding everywhere it appears, waive it instead.
            </Text>
          </Alert>
          <Textarea
            label="Reason"
            description="Recorded in the audit log and shown on the component."
            placeholder="False positive confirmed by the vendor; ticket SEC-123."
            autosize
            minRows={2}
            value={reason}
            onChange={(e) => setReason(e.currentTarget.value)}
            required
            data-autofocus
          />
          <div>
            <Text size="sm" fw={500} mb={4}>
              Expires
            </Text>
            <Chip.Group>
              <Group gap={6}>
                {PRESETS.map((p) => (
                  <Chip key={p.label} size="xs" variant="outline" checked={days === p.days} onChange={() => setDays(p.days)}>
                    {p.label}
                  </Chip>
                ))}
              </Group>
            </Chip.Group>
          </div>
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="submit"
              color="orange"
              disabled={!valid}
              loading={save.isPending}
              leftSection={<IconLockOpen size={16} />}
            >
              Release
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}
