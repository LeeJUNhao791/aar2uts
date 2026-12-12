// Execute only the known UTS syntax subset used by these synthetic fixtures.
// This deterministic dispatcher is not an Android/UTS runtime or real-thread test.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const [index, registerName, stopName, unloadName, method, pagePath] = process.argv.slice(2)
const text = fs.readFileSync(index, 'utf8')
const source = text.replace(/^import .*$/gm, '')
  .replace(/@UTSJS.keepAlive/g, '')
  .replace(/\bexport /g, '')
  .replace(/ implements [A-Za-z_$][\w$]*/g, '')
  .replace(/\boverride /g, '')
  .replace(/:\s*[A-Za-z_$][\w$]*(?:\s*\|\s*null)?(?=\s*[,)=;{])/g, '')
let scanner
class DemoScanner {
  constructor() { scanner = this; this.listener = null }
  start(listener) {
    if (this.throwOnStart) throw new Error('SDK start error')
    if (this.listener) return false
    this.listener = listener
    return true
  }
  stop() { this.listener = null }
  emit(...args) { this.listener?.[method](...args) }
  simulateScan() { this.emit('DEMO-0001'); return this.listener != null }
  simulateDelayedScan() { return this.simulateScan() }
}
let lane = 'worker'
const queued = []
const UTSAndroid = { getDispatcher(target) {
  assert.equal(target, 'main')
  return { async(action, param) { queued.push(() => action(param)) } }
} }
const api = new Function('DemoScanner', 'UTSAndroid', `${source}\nreturn {
  register: ${registerName}, stop: ${stopName}, unload: ${unloadName}
}`)(DemoScanner, UTSAndroid)
function drain() {
  lane = 'main'
  try { while (queued.length) queued.shift()() } finally { lane = 'worker' }
}
const received = []
const receiver = (...args) => { assert.equal(lane, 'main'); received.push(args) }
assert.equal(api.register(receiver), true)
scanner.emit('one', 'first')
scanner.emit('two', 'second')
assert.equal(received.length, 0, 'Worker emission must not invoke receiver inline')
assert.equal(queued.length, 2)
drain()
const argc = text.match(new RegExp(`override ${method}\\(([^)]*)\\)`))[1].split(',').filter(s => s.trim()).length
assert.deepEqual(received, [['one', 'first'].slice(0, argc), ['two', 'second'].slice(0, argc)])
scanner.emit('drop-after-stop')
api.stop()
drain()
assert.equal(received.length, 2, 'Stop must invalidate already queued delivery')
assert.equal(api.register(receiver), true)
scanner.emit('old-subscription')
api.stop()
assert.equal(api.register(receiver), true, 'Reuse the exact receiver object')
scanner.emit('new-subscription')
drain()
assert.equal(received.length, 3)
assert.equal(received[2][0], 'new-subscription')
scanner.emit('drop-after-unload')
api.unload()
drain()
assert.equal(received.length, 3)
api.stop()
scanner.throwOnStart = true
assert.throws(() => api.register(receiver), /SDK start error/, 'SDK errors must propagate')
scanner.throwOnStart = false
api.stop()
assert.equal(api.register(() => { throw new Error('receiver error') }), true)
scanner.emit('error')
assert.throws(drain, /receiver error/, 'Receiver errors must stay observable')
api.stop()
if (pagePath) {
  const hooks = {}
  const script = fs.readFileSync(pagePath, 'utf8').match(/<script setup>([\s\S]*?)<\/script>/)[1]
    .replace(/^import .*$/gm, '')
  const page = new Function('ref', 'onHide', 'onUnload', 'onScan', 'simulateScan',
    'simulateDelayedScan', 'stopScan', `${script}\nreturn {start, count, listening}`)(
      value => ({value}), hook => {hooks.hide = hook}, hook => {hooks.unload = hook},
      api.register, () => scanner.simulateScan(), () => scanner.simulateDelayedScan(), api.stop)
  page.start()
  scanner.emit('page-result')
  drain()
  assert.equal(page.count.value, 1)
  scanner.emit('queued-before-unload')
  hooks.unload()
  drain()
  assert.equal(page.count.value, 1)
  assert.equal(page.listening.value, false)
  page.start()
  scanner.emit('queued-before-hide')
  hooks.hide()
  drain()
  assert.equal(page.count.value, 1)
}
console.log('PASS deterministic main delivery, ordered arguments, stop/restart, unload, and observable errors')
