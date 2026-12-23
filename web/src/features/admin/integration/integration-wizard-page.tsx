import { Navigate } from '@tanstack/react-router'

/** The integration wizard is gone: adding an app is one path now. Its address still works. */
export function IntegrationWizardPage() {
  return <Navigate to="/admin/applications/new" replace />
}
