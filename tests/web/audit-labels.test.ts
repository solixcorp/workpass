import { expect, test } from 'bun:test'
import ts from 'typescript'
import { eventLabel } from '../../web/src/lib/audit-labels'

const root = new URL('../../', import.meta.url).pathname
const eventName = /^[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+$/

test('every built-in event written by the Worker has a Korean label', () => {
  const configFile = ts.readConfigFile(`${root}tsconfig.json`, ts.sys.readFile)
  const config = ts.parseJsonConfigFileContent(configFile.config, ts.sys, root)
  const program = ts.createProgram(config.fileNames, config.options)
  const types = program.getTypeChecker()
  const events = new Map<string, string>()

  function values(node: ts.Expression, depth = 0): string[] {
    if (depth > 12) return []
    if (ts.isStringLiteralLike(node)) return [node.text]
    if (ts.isConditionalExpression(node)) return [...values(node.whenTrue, depth + 1), ...values(node.whenFalse, depth + 1)]
    if (ts.isTemplateExpression(node)) {
      return node.templateSpans.reduce((prefixes, span) => prefixes.flatMap((prefix) =>
        values(span.expression, depth + 1).map((suffix) => prefix + suffix + span.literal.text)), [node.head.text])
    }
    const type = types.getTypeAtLocation(node)
    const literals = (type.isUnion() ? type.types : [type]).flatMap((item) => item.isStringLiteral() ? [item.value] : [])
    if (literals.length) return literals
    const declaration = types.getSymbolAtLocation(node)?.valueDeclaration
    return declaration && ts.isVariableDeclaration(declaration) && declaration.initializer ? values(declaration.initializer, depth + 1) : []
  }

  function add(node: ts.Expression, prefix = '') {
    for (const value of values(node)) {
      const name = prefix + value
      if (eventName.test(name)) events.set(name, node.getSourceFile().fileName.slice(root.length))
    }
  }

  function visit(node: ts.Node) {
    if (ts.isPropertyAssignment(node) && (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name)) && ['event_type', 'eventType'].includes(node.name.text)) add(node.initializer)
    if (ts.isVariableDeclaration(node) && node.initializer) {
      const name = node.name.getText()
      if (/^(?:audit)?eventType$/i.test(name)) add(node.initializer)
      if (name === 'auditEventTypes' && ts.isObjectLiteralExpression(node.initializer)) {
        for (const property of node.initializer.properties) if (ts.isPropertyAssignment(property)) add(property.initializer)
      }
    }
    if (ts.isCallExpression(node)) {
      const name = node.expression.getText()
      if (name === 'auditStandaloneOperation' && node.arguments[1]) add(node.arguments[1])
      else if (name === 'auditEvent' && node.getSourceFile().fileName.endsWith('/src/pam/routes.ts') && node.arguments[1]) add(node.arguments[1], 'pam.')
      // Wrappers that pass a label on to the sink can widen it to string inside the wrapper.
      else if (node.arguments.some((arg) => ts.isStringLiteralLike(arg) && eventName.test(arg.text))) {
        const params = types.getResolvedSignature(node)?.getParameters() ?? []
        for (const [index, arg] of node.arguments.entries()) {
          if (/^(?:audit)?event(?:Type)?$|^(operation|action)$/i.test(params[index]?.name ?? '') || /audit/i.test(name)) add(arg)
        }
      }
    }
    ts.forEachChild(node, visit)
  }

  for (const file of program.getSourceFiles()) {
    if (file.fileName.startsWith(`${root}src/`)) visit(file)
  }
  expect(events.size).toBeGreaterThan(250)
  expect([...events].filter(([name]) => !/[가-힣]/.test(eventLabel(name))).map(([name, file]) => `${name} (${file})`).sort()).toEqual([])
}, 15_000)
