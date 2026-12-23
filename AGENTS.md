# Go Development Guidelines

## 0. Verify language, toolchain, and dependency versions before development

Before writing, modifying, or refactoring any code, inspect the project's dependency declarations and determine the
versions the project actually targets.

- Read `go.mod`, including the `go` and `toolchain` directives (if present), as well as the versions of the relevant
  dependencies. Consider `go.work`, `replace` directives, and vendored dependencies where applicable.
- Check the installed Go toolchain with `go version`. Distinguish the project's minimum supported Go version from the
  toolchain used to build it.
- If the project's target Go version is newer than the latest version the model reliably knows, or if the model is
  uncertain about that version, use the available built-in web search and browsing tools **before implementing
  anything**. Consult the official Go release notes (https://go.dev/doc/devel/release), language specification
  (https://go.dev/ref/spec), and standard library documentation (https://pkg.go.dev/std).
- Review the relevant changes in every release from the last reliably known Go version through the version specified in
  `go.mod`, inclusive. Pay particular attention to language features, standard library additions, deprecated APIs,
  runtime and compiler changes, and changes to idiomatic Go practices.
- For third-party dependencies, consult their official documentation, release notes, or source code for the exact
  versions used by the project whenever an API or its behavior is unfamiliar or uncertain.
- Understand the features and constraints of the target Go version before choosing an implementation. Prefer current,
  idiomatic language and standard library features when they simplify the implementation, improve correctness or
  performance, or make older workarounds unnecessary. Do not introduce features that are unavailable in the project's
  supported versions.
- Do not guess API signatures or behavior based on outdated knowledge. Do not upgrade the Go version or dependencies
  merely to use a newer feature without explicit approval.
- If the required documentation cannot be accessed, state this limitation and do not claim that newer features or APIs
  have been verified.

## 1. Do not introduce unnecessary functions or methods

Do not extract code into a separate function or method if it is only called once and has no independent purpose. Keep
the implementation at the call site unless a separate function is required by another rule, an interface, or the
execution model.

Incorrect:

```go
type ResponsePool struct {
bytesPool *bytesPool
respPool  *sync.Pool
}

func newResponse() *Response {
return &Response{
Headers: make(map[string]string),
Cookies: make(map[string]string),
}
}

func NewResponsePool(size int) *ResponsePool {
return &ResponsePool{
bytesPool: newBytesPool(size),
respPool: &sync.Pool{
New: func () any {
return newResponse()
},
},
}
}
```

The `newResponse` function is unnecessary: it is called at only one site and provides no independent functionality.
Initialize the response directly in the pool's `New` callback.

## 2. Keep functions within their proper context

Do not detach functions from the types or components they belong to. A package should not contain private standalone
functions that logically belong to a specific type.

Incorrect:

```go
func parseAddress() (net.Addr, error) {
// ...
}

type Client struct {
// ...
}

func (c *Client) Run() error {
addr, err := parseAddress()
// ...
}
```

Correct:

```go
type Client struct {
// ...
}

func (c *Client) parseAddress() (net.Addr, error) {
// ...
}

func (c *Client) Run() error {
addr, err := c.parseAddress()
// ...
}
```

## 3. Order function and method declarations by their usage

Place constructors or package initialization functions (`init`) first, followed by private functions and methods, and
then public functions and methods.

Within these groups, order declarations so that a function or method is defined before another function or method calls
it, where possible. Constructors and initialization functions retain their designated position.

## 4. Do not perform redundant validation in low-level components

When implementing low-level components such as repositories, services, queues, and caches, do not add defensive checks
for violations of established internal API contracts. Validation of untrusted user input belongs at the appropriate
boundary; it must not be omitted where the component itself is responsible for that boundary.

Incorrect:

```go
func (p *ResponsePool) Put(resp *Response) {
if resp == nil {
return
}

p.bytesPool.Put(resp.Body)

resp.StatusCode = 0
clear(resp.Headers)
clear(resp.Cookies)
resp.Body = nil

p.respPool.Put(resp)
}
```

The `if resp == nil` check is unnecessary if the method's contract requires a non-nil response. Low-level components
should fail fast when their contracts are violated, just as the Go runtime does, rather than silently ignoring
programmer errors.

## 5. Do not invent usage scenarios

Do not add defensive checks for hypothetical situations that cannot occur within the actual usage context.

Incorrect:

```go
func (p *bytesPool) Put(b []byte) {
if cap(b) < p.size {
return
}

p.pool.Put(b[:0])
}
```

The `cap(b) < p.size` check is unnecessary if all callers of the private `bytesPool` type are controlled within the
package and guarantee the required capacity.

Before adding a check, ask: "Which caller could put a byte slice with `cap(b) < p.size` into this pool?" Inspect the
actual call sites and establish whether the condition is possible. If the private type's contract guarantees that it is
not, omit the check.

Apply Rule 4 as well: low-level components operating on trusted data should not duplicate validation that belongs
elsewhere.

## 6. Account for component initialization during shutdown

When implementing graceful shutdown or other component lifecycle mechanisms, check whether resources have been
initialized before attempting to release them.

Example:

```go
type Storage struct {
db *sql.DB
}

func (s *Storage) Connect() error {
db, err := lib.CreateDB()
if err != nil {
return err
}

s.db = db

return nil
}

func (s *Storage) Close() {
if s.db != nil {
if err := s.db.Close(); err != nil {
log.Print(err)
}
}
}
```

The `s.db != nil` check is required because the component's lifecycle allows `Close()` to be called before the resource
has been initialized.

## 7. Handle errors returned by resource cleanup

As illustrated in Rule 6, handle errors returned by `Close()` on resources implementing `io.Closer`, including
`io.ReadCloser`, `io.WriteCloser`, and similar interfaces.

Do not silently discard cleanup errors using statements such as `_ = reader.Close()`. Log the error using the project's
logging system. If no logging system has been initialized, use the Go standard library's `log` package.

## 8. Do not launch anonymous goroutines

Extract goroutine bodies into named methods, subject to Rule 1. A method required as a goroutine entry point is not
considered an unnecessary abstraction merely because it has one call site.

Incorrect:

```go
type Client struct {
cli *http.Client
}

func (c *Client) Run(ctx context.Context) error {
go func () {
// ...
c.cli.Do(req)
// ...
}()
// ...
}
```

Correct:

```go
type Client struct {
cli *http.Client
}

func (c *Client) poll(ctx context.Context) {
// ...
c.cli.Do(req)
// ...
}

func (c *Client) Run(ctx context.Context) error {
// ...
go c.poll(ctx)
// ...
}
```

## 9. Do not use anonymous deferred functions

Use named methods for deferred cleanup or other deferred logic, subject to Rule 1. A method required to implement
deferred logic is not considered an unnecessary abstraction merely because it has one call site. If an existing function
or method already performs the required operation, defer it directly.

Incorrect:

```go
type Client struct {
conn net.Conn
}

func (c *Client) Run(ctx context.Context) error {
// ...

defer func () {
if err := c.conn.Close(); err != nil {
log.Print(err)
}
}()

// ...
}
```

Correct:

```go
type Client struct {
conn net.Conn
}

func (c *Client) close() {
if err := c.conn.Close(); err != nil {
log.Print(err)
}
}

func (c *Client) Run(ctx context.Context) error {
// ...
defer c.close()
// ...
}
```

## 10. Reuse existing error variables

Do not unnecessarily redeclare error variables. If an `err` variable already exists in the same scope, assign the next
error to it using `=` rather than attempting to redeclare it with `:=`.

Incorrect:

```go
err := user.Delete(userID)
if err != nil {
return err
}

err := accounts.Delete(userID)
if err != nil {
return err
}
```

Correct:

```go
err := user.Delete(userID)
if err != nil {
return err
}

err = accounts.Delete(userID)
if err != nil {
return err
}
```

## 11. Do not use errors.Join for exactly two errors

When combining exactly two errors, use `fmt.Errorf` with multiple `%w` verbs to provide meaningful context and preserve
both underlying errors.

Incorrect:

```go
bus, err := godbus.NewConn(raw, godbus.WithContext(ctx))
if err != nil {
closeErr := raw.Close()

if closeErr != nil {
return nil, errors.Join(err, closeErr)
}

return nil, err
}
```

Correct:

```go
bus, err := godbus.NewConn(raw, godbus.WithContext(ctx))
if err != nil {
if closeErr := raw.Close(); closeErr != nil {
return nil, fmt.Errorf(
"close connection error: %w while handling: %w",
closeErr, err,
)
}

return nil, err
}
```

Using `errors.Join` is permitted when combining more than two errors.

## 12. Prefer the `bytes` package over hand-written byte scans

Before writing a manual byte search, check the standard `bytes` package. When semantics match (for example
`IndexByte`, `LastIndexByte`, `Cut`, `Equal`, `HasPrefix`, `HasSuffix`), prefer the standard operation because it is
clearer and returns slices/indexes without allocating. Keep a specialized loop when it validates the input in the same
pass, computes a length, or maintains state across reads/chunks. Verify hot-path changes for correctness, allocations
over a whole series of calls, and speed on several characteristic input sizes.

## 13. Never use named return parameters

Never use named return parameters (named result values) in Go code in this repository. Use unnamed result types in
function and method signatures, declare local variables explicitly, and return explicit expressions. Naked returns are
prohibited. Do not introduce named results for convenience, documentation, deferred mutation, or any other reason.
This rule concerns result parameters, not ordinary input parameters.

## 14. Do not invent context or unstated requirements

Base decisions only on the explicitly stated task, the current repository state, and explicitly given constraints. Do
not infer or add unrequested context: backward compatibility, migration notes, change history, comparisons with previous
versions, requirements of hypothetical external consumers, legacy/deprecated caveats, or other consequences that were
not requested. If information needed for a decision is missing, ask a question or state the assumption explicitly
rather than filling it in silently. When changing code or documentation, describe only actual current behavior; do not
add anything that was not explicitly requested.
