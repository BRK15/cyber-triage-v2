import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from '../api'
import type { ProposedAction } from '../api'
import { ApprovalBar } from '../components/ApprovalBar'

const actions: ProposedAction[] = [
  { kind: 'isolate_host', target: 'WORKSTATION5', reason: 'credential dumping' },
]

afterEach(() => vi.restoreAllMocks())

describe('ApprovalBar', () => {
  it('shows Approve/Reject only while awaiting approval', () => {
    const decide = vi.fn()
    const { rerender } = render(
      <ApprovalBar incidentId="abc" status="running" actions={actions} decide={decide} />,
    )
    expect(screen.queryByRole('button', { name: /approve/i })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /reject/i })).not.toBeInTheDocument()

    rerender(<ApprovalBar incidentId="abc" status="awaiting_approval" actions={actions} decide={decide} />)
    expect(screen.getByRole('button', { name: /approve/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /reject/i })).toBeInTheDocument()
    expect(screen.getByText(/WORKSTATION5/)).toBeInTheDocument()
  })

  it('Approve calls decide once and disables the buttons while pending', async () => {
    let resolve!: () => void
    const decide = vi.fn(() => new Promise<void>((r) => { resolve = r }))
    render(<ApprovalBar incidentId="abc" status="awaiting_approval" actions={actions} decide={decide} />)

    const approve = screen.getByRole('button', { name: /approve/i })
    await userEvent.click(approve)
    await userEvent.click(approve)

    expect(decide).toHaveBeenCalledTimes(1)
    expect(decide).toHaveBeenCalledWith('abc', { approved: true, channel: 'dashboard' })
    expect(approve).toBeDisabled()
    expect(screen.getByRole('button', { name: /reject/i })).toBeDisabled()
    resolve()
  })

  it('shows "Already decided" on a 409', async () => {
    const decide = vi.fn(() => Promise.reject(new ApiError(409, 'conflict')))
    render(<ApprovalBar incidentId="abc" status="awaiting_approval" actions={actions} decide={decide} />)
    await userEvent.click(screen.getByRole('button', { name: /approve/i }))
    expect(await screen.findByText('Already decided')).toBeInTheDocument()
  })
})
