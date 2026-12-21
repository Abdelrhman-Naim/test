import Workspace from '@/components/workspace';
import { demoReport, demoRepositoryReport } from '@/lib/demo';
import type { Project, RepositoryLink, Scan } from '@/lib/types';

export default async function DemoPage() {
  const project: Project = {
    id: 'preview-project',
    owner_id: 'preview',
    name: 'Academy Security Demo',
    url: 'https://academy.example/',
    token: 'not-a-real-verification-token',
    verified_until: 0,
    created_at: 1793970000000,
  };

  const plainUrlResult = JSON.parse(JSON.stringify(demoReport())) as ReturnType<typeof demoReport>;
  const plainRepoResult = JSON.parse(
    JSON.stringify(await demoRepositoryReport()),
  ) as Awaited<ReturnType<typeof demoRepositoryReport>>;

  const urlScan: Scan = {
    id: 'preview-scan',
    project_id: project.id,
    owner_id: 'preview',
    kind: 'url',
    status: 'completed',
    stage: 'Demo URL Security Report',
    created_at: 1793970000000,
    updated_at: 1793970000000,
    lease_until: 0,
    error: null,
    is_demo: 1,
    result: plainUrlResult,
  };

  const repository: RepositoryLink = {
    id: 'preview-link',
    project_id: project.id,
    owner: 'aegis-demo',
    name: 'academy-fixture',
    branch: 'demo',
    private: false,
    hasToken: false,
    updated_at: 1793970000000,
  };

  const repoScan: Scan = {
    ...urlScan,
    id: 'preview-repository',
    kind: 'repository',
    repository,
    stage: 'Demo Repository Security Report',
    result: plainRepoResult,
  };

  return (
    <Workspace
      preview
      initial={{
        user: { id: 'preview', email: 'developer@example.test' },
        projects: [project],
        scans: [urlScan, repoScan],
        repositories: [repository],
        workerOnline: true,
        worker: {
          online: true,
          compatible: true,
          version: '0.12.0',
          mode: 'serverless-http',
          detail: 'Preview fixture mode',
        },
        ai: {
          provider: 'Gemini',
          model: 'gemini-2.5-flash',
          vision: false,
          patch: false,
        },
      }}
    />
  );
}
