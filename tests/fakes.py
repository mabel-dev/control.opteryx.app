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
`.get()`, `.set()`, `.update()`, `.delete()`, and `.parent`/`.id` traversal.
Not a general Firestore emulator - just enough to drive the real route code
against controllable fixtures instead of a live database.
"""

from typing import Optional

from opteryx_shared_services.config import get_config


class FakeDocSnapshot:
    def __init__(self, doc_id, data, reference):
        self.id = doc_id
        self._data = data
        self.exists = data is not None
        self.reference = reference

    def to_dict(self):
        return dict(self._data) if self._data is not None else None

    def get(self, field):
        return (self._data or {}).get(field)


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

    def stream(self):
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

    def get(self):
        data = self._store.get(self.path)
        return FakeDocSnapshot(self.id, data, self)

    def set(self, data, merge=False):
        if merge and self.path in self._store:
            self._store[self.path].update(dict(data))
            return
        self._store[self.path] = dict(data)

    def update(self, data):
        current = self._store.get(self.path)
        if current is None:
            raise KeyError(f"no document at {self.path!r} to update")
        current.update(data)
        self._store[self.path] = current

    def delete(self):
        self._store.pop(self.path, None)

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

    def stream(self):
        return iter(self._direct_children())


class FakeWriteBatch:
    """Records writes and applies them on `commit()`, like the real
    `WriteBatch`. Applying eagerly would make every batch-using test pass
    while proving nothing about what a batch is for."""

    def __init__(self):
        self._ops = []
        self.committed = False

    def set(self, ref, data, merge=False):
        self._ops.append(lambda: ref.set(data, merge=merge))

    def update(self, ref, data):
        self._ops.append(lambda: ref.update(data))

    def delete(self, ref):
        self._ops.append(lambda: ref.delete())

    def commit(self):
        for op in self._ops:
            op()
        self.committed = True
        return []


class FakeFirestore:
    """A single in-memory Firestore "database" - a flat {path: data} store."""

    def __init__(self):
        self._store = {}
        self.batches = []

    def seed(self, path, data):
        """Test helper: place a document directly at a slash-separated path."""
        self._store[path] = dict(data)
        return self

    def collection(self, name):
        return FakeCollectionRef(self._store, name)

    def batch(self):
        batch = FakeWriteBatch()
        self.batches.append(batch)
        return batch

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
