import { ActionIcon, Anchor, Badge, Group, Paper, Table, Text, Title, Tooltip } from '@mantine/core';
import { IconLockOpen, IconTrash } from '@tabler/icons-react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Link } from 'react-router';
import { api, unwrapVoid, type ComponentRelease } from '../../api/client';
import { qk2, useComponentReleases } from '../../api/queries';
import { ConfirmDelete } from '../../components/ConfirmDelete';
import { componentRef } from '../../components/ReleaseModal';
import { EmptyState, QueryError, TableSkeleton } from '../../components/states';
import { formatDate, formatRelative } from '../../lib/format';
import { notifySuccess } from '../../lib/notify';

function StatusBadge({ r }: { r: ComponentRelease }) {
  if (r.active) {
    return (
      <Badge variant="light" color="orange" tt="none" radius="sm">
        active
      </Badge>
    );
  }
  return (
    <Tooltip
      label={r.contentChanged ? 'The content changed after the release' : `Expired ${formatDate(r.expiresAt)}`}
      withArrow
    >
      <Badge variant="light" color="gray" tt="none" radius="sm">
        {r.contentChanged ? 'content changed' : 'expired'}
      </Badge>
    </Tooltip>
  );
}

/** Components released by administrators: scanning doesn't block their downloads. */
export function ReleasesSection() {
  const { data, isPending, error, refetch } = useComponentReleases();
  const qc = useQueryClient();
  const [revoking, setRevoking] = useState<ComponentRelease | null>(null);

  const revoke = useMutation({
    mutationFn: (id: string) => unwrapVoid(api.DELETE('/components/{id}/release', { params: { path: { id } } })),
    onSuccess: () => {
      if (revoking) notifySuccess(`Release of ${componentRef(revoking)} revoked`);
      setRevoking(null);
      qc.invalidateQueries({ queryKey: qk2.componentReleases });
      qc.invalidateQueries({ queryKey: ['component-scans'] });
    },
  });

  return (
    <>
      <Group mt="xl" mb="xs" gap="xs" align="baseline">
        <Title order={4}>Released components</Title>
        <Text size="sm" c="dimmed">
          Scanning doesn't block downloads of these components while their release applies.
        </Text>
      </Group>
      <Paper p={0}>
        {error ? (
          <div style={{ padding: 12 }}>
            <QueryError error={error} retry={refetch} feature="Component releases" />
          </div>
        ) : isPending ? (
          <TableSkeleton rows={2} cols={5} />
        ) : data.length === 0 ? (
          <EmptyState
            icon={<IconLockOpen size={28} stroke={1.5} />}
            title="No released components"
            description="Release a blocked component from its scan panel when it must be downloadable despite its scan state."
          />
        ) : (
          <Table.ScrollContainer minWidth={820}>
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Component</Table.Th>
                  <Table.Th>Repository</Table.Th>
                  <Table.Th>Reason</Table.Th>
                  <Table.Th>Released</Table.Th>
                  <Table.Th>Expires</Table.Th>
                  <Table.Th>Status</Table.Th>
                  <Table.Th w={50} />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {data.map((r) => (
                  <Table.Tr key={r.componentId} style={r.active ? undefined : { opacity: 0.6 }}>
                    <Table.Td>
                      <Anchor component={Link} to={`/components/${r.componentId}`} size="sm" ff="monospace" fw={500}>
                        {componentRef(r)}
                      </Anchor>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" ff="monospace">
                        {r.repository}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" lineClamp={2} maw={320} title={r.reason}>
                        {r.reason}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" title={formatDate(r.createdAt)}>
                        {formatRelative(r.createdAt)}
                      </Text>
                      <Text size="xs" c="dimmed">
                        by {r.createdBy}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" c={r.expiresAt ? undefined : 'dimmed'} title={formatDate(r.expiresAt)}>
                        {r.expiresAt ? formatRelative(r.expiresAt) : 'never'}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <StatusBadge r={r} />
                    </Table.Td>
                    <Table.Td>
                      <Tooltip label={r.active ? 'Revoke' : 'Remove'}>
                        <ActionIcon variant="subtle" color="red" onClick={() => setRevoking(r)} aria-label="Revoke">
                          <IconTrash size={16} />
                        </ActionIcon>
                      </Tooltip>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        )}
      </Paper>
      <ConfirmDelete
        opened={!!revoking}
        onClose={() => setRevoking(null)}
        onConfirm={() => revoking && revoke.mutate(revoking.componentId)}
        loading={revoke.isPending}
        title="Revoke release"
      >
        Revoke the release of <b>{revoking && componentRef(revoking)}</b> in <code>{revoking?.repository}</code>? Its
        downloads are gated by scanning again.
      </ConfirmDelete>
    </>
  );
}
