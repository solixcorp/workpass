import { HooksSection } from './hooks-section'
import { WorkflowsSection } from './workflows-section'

/** What this system asks others before it answers, and what it does by itself after something happened. */
export function HooksWorkflowsTab() {
  return (
    <div className="flex flex-col gap-10">
      <HooksSection />
      <WorkflowsSection />
    </div>
  )
}
