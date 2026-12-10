"""In-memory Firestore test double.

Modeled on policy.opteryx's `tests/fakes.py`, adapted for the calling
conventions this repo's Firestore access code actually uses:

- `app/billing_accounts.py` and `app/routes/v1/accounts.py` call `.where()`
  with the classic positional signature (`field_path, op_string, value`),
  not the `filter=FieldFilter(...)` keyword form policy.opteryx uses - so
  `where()` here matches that.
- `find_existing_membership()` and `list_accounts()` both walk
  `doc.reference.parent.parent.id` to recover the account id from a
  collection-group hit, and the DELETE cascade calls
  `member_snap.reference.delete()` - so, unlike policy.opteryx's lightweight
  `_Ref` (a bare path holder), references here are full `FakeDocumentRef`/
  `FakeCollectionRef` objects supporting `.id`, `.parent`, and `.delete()`.

Covers exactly the surface this repo's Firestore code exercises: `.collection()`
/ `.document()` chains (including auto-id `.document()` with no argument),
`.collection_group()`, `.where(field, op, value)`, `.limit()`, `.stream()`,
`.get()`, `.create()`, `.set()`, `.update()`, `.delete()`, batches,
transactions, and `.parent`/`.id` traversal. Not a general Firestore emulator -
just enough to drive the real route code against controllable fixtures instead
of a live database.

Where the double does emulate something, it raises what the real client raises
- `AlreadyExists`, `NotFound`, `Aborted`, `ReadAfterWriteError`, imported from
the real libraries - so an `except` clause in production code behaves the same
under test. Every write, batched or not, goes through one all-or-nothing commit
(`_commit_writes`), and a snapshot is a copy of the document as it was when it
was read. Transactions are described on `FakeTransaction`.
"""

import copy
from typing import Optional

from google.api_core.exceptions import Aborted
from google.api_core.exceptions import AlreadyExists
from google.api_core.exceptions import NotFound
from google.api_core.gapic_v1.method import DEFAULT
from google.cloud.firestore_v1 import ReadAfterWriteError

from opteryx_shared_services.config import get_config

_NO_TRANSACTIONAL_QUERIES = (
    "queries inside a transaction are not emulated by the fake Firestore: read the "
    "documents the transaction depends on by key, which is what its conflict "
    "detection is built on"
)


def _refuse_option(option):
    """Write preconditions are not emulated. Ignoring one would make a write
    that production refuses succeed under test, so say so instead."""
    if option is not None:
        raise NotImplementedError("write preconditions (option=...) are not emulated by the fake")


def _refuse_field_merge(merge):
    """`merge=[...]` merges only the named fields; the fake merges all of them.
    Close enough to be wrong quietly, so it refuses instead."""
    if not isinstance(merge, bool):
        raise NotImplementedError("merge=<field list> is not emulated by the fake; use merge=True")


class _VersionedStore(dict):
    """The flat `{path: data}` store, counting writes to each path.

    A transaction records the version of every document it reads and refuses
    to commit if any of them has moved since - see `FakeTransaction._commit`.
    Counting here, in the one dict every reference writes through, means a
    plain `ref.set()`, a batch, `seed()` and another transaction all register
    as writes without each having to remember to say so.

    Only the mutators the double itself uses are counted. A test that reaches
    in and edits a stored dict in place is tampering, not writing, and is not
    seen.
    """

    def __init__(self):
        super().__init__()
        self._versions = {}

    def version(self, path):
        return self._versions.get(path, 0)

    def _bump(self, path):
        self._versions[path] = self._versions.get(path, 0) + 1

    def __setitem__(self, path, value):
        super().__setitem__(path, value)
        self._bump(path)

    def __delitem__(self, path):
        super().__delitem__(path)
        self._bump(path)

    def pop(self, path, *default):
        present = path in self
        value = super().pop(path, *default)
        if present:
            self._bump(path)
        return value


def _commit_writes(store, writes):
    """Apply `writes` to `store` all-or-nothing, as one Firestore commit does.

    Each write is `(kind, path, data, merge)`. They are applied in order to a
    staged view, so a later write sees an earlier one - a `create` after a
    `delete` of the same document succeeds, as it does in a real commit - and
    nothing reaches the store unless every one of them succeeds. Applying them
    one at a time instead would leave the first half of a failed batch
    written, which is precisely what a batch or a transaction exists to rule
    out, and every test of that guarantee would pass for the wrong reason.
    """
    staged = {}

    def current(path):
        return staged[path] if path in staged else store.get(path)

    for kind, path, data, merge in writes:
        existing = current(path)
        if kind == "create":
            if existing is not None:
                raise AlreadyExists(f"Document already exists: {path}")
            staged[path] = copy.deepcopy(data)
        elif kind == "set":
            if merge and existing is not None:
                merged = dict(existing)
                merged.update(copy.deepcopy(data))
                staged[path] = merged
            else:
                staged[path] = copy.deepcopy(data)
        elif kind == "update":
            if existing is None:
                raise NotFound(f"No document to update: {path}")
            updated = dict(existing)
            updated.update(copy.deepcopy(data))
            staged[path] = updated
        elif kind == "delete":
            staged[path] = None
        else:  # pragma: no cover - a typo in this module, not a test outcome
            raise ValueError(f"unknown write kind {kind!r}")

    for path, data in staged.items():
        if data is None:
            store.pop(path, None)
        else:
            store[path] = data
    return [None] * len(writes)


class FakeDocSnapshot:
    def __init__(self, doc_id, data, reference):
        self.id = doc_id
        # The store's own dict, uncopied - and still the document AS IT WAS
        # when read, because nothing mutates a stored dict: `_commit_writes`
        # replaces a document with a new one rather than editing it. What a
        # caller can reach is copied on the way out instead, below.
        self._data = data
        self.exists = data is not None
        self.reference = reference

    def to_dict(self):
        # Deep, as the real `DocumentSnapshot.to_dict` is: a caller editing a
        # nested map in what it got back must not be editing the store.
        return copy.deepcopy(self._data) if self._data is not None else None

    def get(self, field):
        # Deep for the same reason, as the real `DocumentSnapshot.get` is.
        return copy.deepcopy((self._data or {}).get(field))


def _matches(data, field_path, op_string, value):
    v = data.get(field_path)
    if op_string == "==":
        return v == value
    if op_string == "in":
        return v in value
    raise NotImplementedError(f"fake Firestore does not support op {op_string!r}")


def _unpack_where(field_path, op_string, value, filter):
    """Accept BOTH `where` call styles the real client supports.

    Positional `(field_path, op_string, value)` is the legacy form; the modern
    one is `where(filter=FieldFilter(path, op, value))`. Production code uses
    both -- the access routes moved to `FieldFilter` while these routes did not
    -- so a fake that understood only one silently failed every query written in
    the other style, and did it by returning nothing rather than by raising.
    """
    if filter is not None:
        return filter.field_path, filter.op_string, filter.value
    return field_path, op_string, value


class FakeQuery:
    def __init__(self, docs):
        self._docs = list(docs)

    def where(self, field_path=None, op_string=None, value=None, filter=None):
        field_path, op_string, value = _unpack_where(field_path, op_string, value, filter)
        return FakeQuery(
            [d for d in self._docs if _matches(d._data or {}, field_path, op_string, value)]
        )

    def limit(self, n):
        return FakeQuery(self._docs[:n])

    def order_by(self, field_path, direction="ASCENDING"):
        """Sort by a field, missing values last.

        Firestore actually *excludes* documents missing the ordered field from
        an `order_by` result. That is deliberately not emulated: the route
        using this (the denials feed) orders by a field its writer always
        sets, and a fake that silently dropped rows would let a test pass for
        the wrong reason if that ever stopped being true.
        """
        present = [d for d in self._docs if (d._data or {}).get(field_path) is not None]
        missing = [d for d in self._docs if (d._data or {}).get(field_path) is None]
        present.sort(
            key=lambda d: (d._data or {}).get(field_path),
            reverse=str(direction).upper().startswith("DESC"),
        )
        return FakeQuery(present + missing)

    def stream(self, transaction=None, retry=DEFAULT, timeout=None, **kwargs):
        if transaction is not None:
            raise NotImplementedError(_NO_TRANSACTIONAL_QUERIES)
        return iter(self._docs)


class FakeDocumentRef:
    def __init__(self, store, path):
        self._store = store
        self.path = path

    @property
    def id(self):
        return self.path.rsplit("/", 1)[-1]

    @property
    def parent(self):
        parent_path = self.path.rsplit("/", 1)[0]
        return FakeCollectionRef(self._store, parent_path)

    def get(
        self, field_paths=None, transaction=None, retry=DEFAULT, timeout=None, *, read_time=None
    ):
        """Read the document - with `transaction`, as one of that transaction's
        reads, so its commit can tell whether the document moved underneath it.

        Eager, as the real one is (it calls `next()` on the read itself), unlike
        `FakeTransaction.get`, which is lazy. `field_paths` is accepted and
        ignored: the whole document comes back, never less than asked for.
        """
        if read_time is not None:
            raise NotImplementedError("read_time is not emulated by the fake")
        if transaction is not None:
            transaction._record_read(self)
        return FakeDocSnapshot(self.id, self._store.get(self.path), self)

    def create(self, document_data, retry=DEFAULT, timeout=None):
        """Write the document only if it does not exist - `AlreadyExists` if it
        does. The one write whose success depends on what is already there."""
        return _commit_writes(self._store, [("create", self.path, document_data, False)])[0]

    def set(self, document_data, merge=False, retry=DEFAULT, timeout=None):
        _refuse_field_merge(merge)
        return _commit_writes(self._store, [("set", self.path, document_data, merge)])[0]

    def update(self, field_updates, option=None, retry=DEFAULT, timeout=None):
        """`NotFound` for a missing document, as the real client raises."""
        _refuse_option(option)
        return _commit_writes(self._store, [("update", self.path, field_updates, False)])[0]

    def delete(self, option=None, retry=DEFAULT, timeout=None):
        _refuse_option(option)
        _commit_writes(self._store, [("delete", self.path, None, False)])

    def collection(self, name):
        return FakeCollectionRef(self._store, f"{self.path}/{name}")


class FakeCollectionRef:
    def __init__(self, store, path):
        self._store = store
        self.path = path
        self._auto_id = 0

    @property
    def id(self):
        return self.path.rsplit("/", 1)[-1]

    @property
    def parent(self):
        parts = self.path.rsplit("/", 1)
        if len(parts) == 1:
            return None
        return FakeDocumentRef(self._store, parts[0])

    def document(self, doc_id=None):
        if doc_id is None:
            self._auto_id += 1
            doc_id = f"auto{self._auto_id}"
        return FakeDocumentRef(self._store, f"{self.path}/{doc_id}")

    def _direct_children(self):
        prefix = self.path + "/"
        docs = []
        for full_path, data in self._store.items():
            if full_path.startswith(prefix) and "/" not in full_path[len(prefix) :]:
                doc_id = full_path[len(prefix) :]
                docs.append(FakeDocSnapshot(doc_id, data, FakeDocumentRef(self._store, full_path)))
        return docs

    def where(self, field_path=None, op_string=None, value=None, filter=None):
        field_path, op_string, value = _unpack_where(field_path, op_string, value, filter)
        return FakeQuery(self._direct_children()).where(field_path, op_string, value)

    def order_by(self, field_path, direction="ASCENDING"):
        return FakeQuery(self._direct_children()).order_by(field_path, direction)

    def limit(self, n):
        return FakeQuery(self._direct_children()).limit(n)

    def stream(self, transaction=None, retry=DEFAULT, timeout=None, **kwargs):
        if transaction is not None:
            raise NotImplementedError(_NO_TRANSACTIONAL_QUERIES)
        return iter(self._direct_children())


class FakeWriteBatch:
    """Records writes and applies them on `commit()`, like the real
    `WriteBatch` - all of them or none. Applying eagerly would make every
    batch-using test pass while proving nothing about what a batch is for, and
    applying them one by one would do the same for a batch that fails half way.
    """

    def __init__(self, store=None):
        self._store = store
        self._writes = []
        self.committed = False

    def create(self, reference, document_data):
        self._add("create", reference, document_data)

    def set(self, reference, document_data, merge=False):
        _refuse_field_merge(merge)
        self._add("set", reference, document_data, merge)

    def update(self, reference, field_updates, option=None):
        _refuse_option(option)
        self._add("update", reference, field_updates)

    def delete(self, reference, option=None):
        _refuse_option(option)
        self._add("delete", reference)

    def _add(self, kind, reference, data=None, merge=False):
        if self._store is None:
            self._store = reference._store
        if reference._store is not self._store:
            raise ValueError("a batch cannot span two FakeFirestore instances")
        self._writes.append((kind, reference.path, data, merge))

    def commit(self, retry=DEFAULT, timeout=None):
        results = _commit_writes(self._store, self._writes) if self._writes else []
        self.committed = True
        return results


class FakeTransaction:
    """Stand-in for `google.cloud.firestore_v1.transaction.Transaction`.

    Built to be driven by the REAL `google.cloud.firestore.transactional`
    decorator, not a copy of it. That decorator runs its retry loop through a
    handful of the transaction's private members - `_clean_up`, `_begin`, `_id`,
    `_read_only`, `_max_attempts`, `_commit`, `_rollback` - and this implements
    exactly those, so production code decorates its function the normal way and
    the retry loop under test is the one production runs.
    `test_firestore_double_matches_the_real_client.py` drives the real decorator
    against this, so a library upgrade that starts touching something else
    fails there, by name, rather than somewhere obscure.

    Concurrency is modelled optimistically: every read records the store's
    version of that document, and `_commit` raises the real `Aborted` if any of
    them has moved since. The real server locks pessimistically instead, but
    what application code can observe is the same - its function may be run
    more than once, and the outcome is as if the transactions ran one after
    another. That observable contract is what this exists to let tests
    exercise. To land a competing write mid-flight, see
    `FakeFirestore.interleave`.

    Faithful where it is easy to be unfaithful by accident:

    - `get()` is LAZY. It returns a generator, as the real one does, and the
      read happens only when that is iterated. Code that uses
      `transaction.get(ref)` as a snapshot fails here as it would in
      production. `ref.get(transaction=...)` is the eager form.
    - Reading after writing raises the real `ReadAfterWriteError`.
    - Writes are buffered, invisible until commit, then applied all-or-nothing;
      a `create` of a document that exists fails the whole commit with the real
      `AlreadyExists`.
    - A read-only transaction refuses writes with `ValueError`.

    Not emulated: queries inside a transaction (read by key), `read_time`, and
    write preconditions (`option=`). Each raises rather than quietly doing
    something else.
    """

    def __init__(self, db, max_attempts=5, read_only=False):
        self._db = db
        self._max_attempts = max_attempts
        self._read_only = read_only
        self._id = None
        self._writes = []
        self._read_versions = {}
        self.write_results = None

    @property
    def in_progress(self):
        return self._id is not None

    @property
    def id(self):
        return self._id

    # -- the private surface the real `transactional` decorator drives --------

    def _begin(self, retry_id=None):
        if self.in_progress:
            raise ValueError(f"cannot begin transaction {self._id!r}: already in progress")
        self._db.transaction_attempts += 1
        self._id = f"fake-transaction-{self._db.transaction_attempts}".encode()

    def _clean_up(self):
        self._writes = []
        self._read_versions = {}
        self._id = None

    def _rollback(self):
        if not self.in_progress:
            raise ValueError("cannot roll back: no transaction in progress")
        self._clean_up()

    def _commit(self):
        if not self.in_progress:
            raise ValueError("cannot commit: no transaction in progress")
        self._db._run_interleaved()
        store = self._db._store
        for path, seen in self._read_versions.items():
            if store.version(path) != seen:
                # Deliberately not cleaned up: the real `_commit` cleans up
                # only after a successful RPC, and leaves the decorator's next
                # attempt - or its rollback - to do it.
                raise Aborted(f"Transaction contention: {path} changed after it was read")
        results = _commit_writes(store, self._writes)
        self._clean_up()
        self.write_results = results
        return results

    # -- reads ---------------------------------------------------------------

    def _record_read(self, reference):
        if not self.in_progress:
            raise ValueError("transaction is not in progress")
        if self._writes:
            raise ReadAfterWriteError("Attempted read after write in a transaction.")
        self._check_same_database(reference)
        self._read_versions.setdefault(reference.path, self._db._store.version(reference.path))

    def get(
        self, ref_or_query, retry=DEFAULT, timeout=None, *, explain_options=None, read_time=None
    ):
        if read_time is not None:
            raise NotImplementedError("read_time is not emulated by the fake")
        if isinstance(ref_or_query, FakeDocumentRef):
            return self._reads([ref_or_query])
        if isinstance(ref_or_query, FakeQuery):
            raise NotImplementedError(_NO_TRANSACTIONAL_QUERIES)
        raise ValueError(
            'Value for argument "ref_or_query" must be a DocumentReference or a Query.'
        )

    def get_all(self, references, retry=DEFAULT, timeout=None, *, read_time=None):
        if read_time is not None:
            raise NotImplementedError("read_time is not emulated by the fake")
        return self._reads(list(references))

    def _reads(self, references):
        for reference in references:
            yield reference.get(transaction=self)

    # -- writes: buffered until commit ---------------------------------------

    def create(self, reference, document_data):
        self._buffer("create", reference, document_data)

    def set(self, reference, document_data, merge=False):
        _refuse_field_merge(merge)
        self._buffer("set", reference, document_data, merge)

    def update(self, reference, field_updates, option=None):
        _refuse_option(option)
        self._buffer("update", reference, field_updates)

    def delete(self, reference, option=None):
        _refuse_option(option)
        self._buffer("delete", reference)

    def _buffer(self, kind, reference, data=None, merge=False):
        if self._read_only:
            raise ValueError("Cannot perform write operation in read-only transaction.")
        self._check_same_database(reference)
        self._writes.append((kind, reference.path, data, merge))

    def _check_same_database(self, reference):
        if reference._store is not self._db._store:
            raise ValueError("reference belongs to a different FakeFirestore than this transaction")


class FakeFirestore:
    """A single in-memory Firestore "database" - a flat {path: data} store."""

    def __init__(self):
        self._store = _VersionedStore()
        self.batches = []
        # How many times any transaction on this database has begun - one per
        # attempt, so a test can see that a conflict made the function re-run.
        self.transaction_attempts = 0
        self._interleaved = []

    def seed(self, path, data):
        """Test helper: place a document directly at a slash-separated path."""
        self._store[path] = dict(data)
        return self

    def collection(self, name):
        return FakeCollectionRef(self._store, name)

    def batch(self):
        batch = FakeWriteBatch(self._store)
        self.batches.append(batch)
        return batch

    def transaction(self, max_attempts=5, read_only=False):
        return FakeTransaction(self, max_attempts=max_attempts, read_only=read_only)

    def interleave(self, write):
        """Run `write` just before the next transaction commits.

        How a test puts a concurrent writer between a transaction's reads and
        its commit: `write` is any callable - a `ref.set()`, a `ref.create()`, a
        whole competing transaction - and it lands after the transaction has
        read and decided, so the commit finds that what it read has moved.
        Single-shot: the retry runs without it, which is how a test watches the
        function re-run against the new state.
        """
        self._interleaved.append(write)

    def _run_interleaved(self):
        pending, self._interleaved = self._interleaved, []
        for write in pending:
            write()

    def collection_group(self, name):
        docs = []
        for full_path, data in self._store.items():
            parts = full_path.split("/")
            if len(parts) >= 2 and parts[-2] == name:
                docs.append(FakeDocSnapshot(parts[-1], data, FakeDocumentRef(self._store, full_path)))
        return FakeQuery(docs)


def firestore_client_double(client, by_database: dict = None):
    """Stand-in for `app.core._get_firestore_client`, WITH ITS SIGNATURE.

    The real function takes the Firestore database to open
    (default: `CLIENTS_FIRESTORE_DATABASE`) and routes genuinely depend
    on which one they ask for: the accounts routes open
    `CLIENTS_FIRESTORE_DATABASE`, `app.workspaces` opens the catalogs database,
    and `test_access_policy_endpoints` hands back a DIFFERENT store per name.

    A zero-argument `lambda: fake` therefore does not stand in for it, it only
    happens to work until a caller passes the argument - and when one did, the
    `TypeError` surfaced as a bare 500, which took out 101 tests across six
    files at once and disguised itself as six unrelated failures. Worse, the
    two tests asserting "this route reports a real status, not a bare 500"
    failed WITH a bare 500 of exactly this making.

    So doubles are built here, once, from the real signature. `by_database`
    maps a database name to its own client for a test that needs them told
    apart; omit it and every name gets `client`.

    The returned function records what it was asked for on
    `.requested_databases`, so a test can assert which database a route opened
    rather than taking it on trust.
    """

    def _double(database: Optional[str] = None):
        if database is None:
            database = get_config("CLIENTS_FIRESTORE_DATABASE", "(default)")
        _double.requested_databases.append(database)
        if by_database is None:
            return client
        return by_database[database]

    _double.requested_databases = []
    return _double
