import { describe, expect, test } from 'bun:test'
import { matchesGroupRule } from '../../src/groups/rules-engine'
import { adminRoleNames } from '../../web/src/lib/admin-roles'
import {
  changeField, conditionProblem, describeCondition, emptyCondition, ROLE_CHOICES, roleChoice, ruleBody, ruleToForm, withRole,
  type ConditionForm, type GroupRule,
} from '../../web/src/lib/group-rules'

const rule: GroupRule = {
  id: 'r1', name: '디자인', matchMode: 'any', targetGroupIds: ['g1'], excludedUserIds: ['u9'], removeWhenUnmatched: false, enabled: true, lastEvaluatedAt: null,
  conditions: [
    { field: 'emailDomain', operator: 'in', value: ['a.com', 'b.com'] },
    { field: 'attr:level', operator: 'eq', value: 3 },
    { field: 'attr:contractor', operator: 'neq', value: true },
    { field: 'name', operator: 'startsWith', value: '김' },
  ],
}
const condition = (patch: Partial<ConditionForm>): ConditionForm => ({ ...emptyCondition(), ...patch })
const person = (patch: object) => ({ id: 'u1', email: 'kim@example.com', name: '김하나', role: 'user', banned: 0, ...patch })
const matches = (form: ConditionForm, user = {}, attributes = {}) =>
  matchesGroupRule(person(user), attributes, ruleBody({ ...ruleToForm(null), conditions: [form] }, false) as Parameters<typeof matchesGroupRule>[2])

describe('group rules', () => {
  test('an unchanged rule goes back whole: value types, left-out people and on/off', () => {
    const { id: _id, lastEvaluatedAt: _at, ...kept } = rule
    expect(ruleBody(ruleToForm(rule), rule.enabled)).toEqual(kept)
  })

  test('typed values reach the server the way it compares them', () => {
    expect(matches(condition({ value: ' @Example.com ' }))).toBeTrue()
    expect(matches(condition({ field: 'email', operator: 'in', value: 'x@y.z, KIM@example.com,' }))).toBeTrue()
    expect(matches(condition({ field: 'attribute', attribute: 'level', kind: 'number', value: '3' }), {}, { level: 3 })).toBeTrue()
    expect(matches(condition({ field: 'attribute', attribute: 'level', kind: 'string', value: '3' }), {}, { level: 3 })).toBeFalse()
    expect(matches(condition({ field: 'attribute', attribute: 'remote', kind: 'boolean', value: 'false' }), {}, { remote: false })).toBeTrue()
    // A number kind left over from another operator does not turn text into a number.
    expect(ruleBody({ ...ruleToForm(null), conditions: [condition({ field: 'attribute', attribute: 'code', operator: 'contains', kind: 'number', value: '12' })] }, false).conditions[0]!.value).toBe('12')
  })

  test('each role choice finds that role and no other', () => {
    const people: Record<string, string[]> = { none: ['user'], admin: ['admin', 'admin,user'], auditor: ['user,auditor'], helpdesk: ['user,helpdesk'], app_admin: ['user,app_admin'] }
    for (const { key } of ROLE_CHOICES) {
      const form = withRole(changeField('role'), key)
      expect(roleChoice(form)).toBe(key)
      for (const [held, roles] of Object.entries(people)) for (const role of roles) expect(matches(form, { role })).toBe(held === key)
    }
    expect(roleChoice({ operator: 'contains', value: 'admin' })).toBeNull()
  })

  test('says what is missing before anything is sent', () => {
    expect(conditionProblem(condition({}))).toContain('값')
    expect(conditionProblem(condition({ value: '@' }))).toContain('값')
    expect(conditionProblem(condition({ operator: 'in', value: ' , ' }))).toContain('하나 이상')
    expect(conditionProblem(condition({ field: 'attribute', value: 'x' }))).toContain('속성 이름')
    expect(conditionProblem(condition({ field: 'attribute', attribute: '부서', value: 'x' }))).toContain('영문')
    expect(conditionProblem(condition({ field: 'attribute', attribute: 'n', kind: 'number', value: 'x' }))).toContain('숫자')
    expect(conditionProblem(condition({ value: 'example.com' }))).toBeNull()
  })

  test('reads as plain words', () => {
    expect(rule.conditions.map(describeCondition)).toEqual([
      '이메일 도메인 ‘a.com, b.com’ 중 하나', '속성 level ‘3’ 일치', '속성 contractor ‘참’ 일치하지 않음', '이름 ‘김’(으)로 시작',
    ])
    expect(describeCondition({ field: 'role', operator: 'contains', value: 'helpdesk' })).toBe('사용자 지원 관리자')
    expect(adminRoleNames('user,app_admin')).toEqual(['앱 관리자'])
    expect(adminRoleNames('user')).toEqual([])
  })
})
