"""In-memory Firestore test double.

Covers exactly the surface app/routes/v1/access.py exercises: `.collection()` /
`.document()` chains, `.collection_group()`, `.where(filter=FieldFilter(...))`,
`.limit()`, `.stream()`, `.get()`, `.set()`, `.update()`, `.delete()`, a
set-only `.batch()`, and the
document-snapshot attributes (`.exists`, `.to_dict()`, `.get(field)`, `.id`,
`.reference.path`, `.reference.parent.parent` for walking a subcollection doc
back to its owning document). Not a general Firestore emulator -- just enough
to drive the real validation/query code against controllable fixtures instead
of a live database.
"""


class _Ref:
    def __init__(self, store, path):
        self._store = store
        self.path = path

    @property
    def parent(self):
        # "clients/xb500/identities/doc1" -> collection "clients/xb500/identities"
        parent_path, _, _ = self.path.rpartition("/")
        return FakeCollectionRef(self._store, parent_path)


class FakeDocSnapshot:
    def __init__(self, doc_id, data, path, store):
        self.id = doc_id
        self._data = data
        self.exists = data is not None
        self.reference = _Ref(store, path)

    def to_dict(self):
        return dict(self._data) if self._data is not None else None

    def get(self, field):
        return (self._data or {}).get(field)


def _matches(data, filt):
    value = data.get(filt.field_path)
    if filt.op_string == "==":
        return value == filt.value
    if filt.op_string == "in":
        return value in filt.value
    raise NotImplementedError(f"fake Firestore does not support op {filt.op_string!r}")


class FakeQuery:
    def __init__(self, docs):
        self._docs = list(docs)

    def where(self, filter):
        return FakeQuery([d for d in self._docs if _matches(d._data or {}, filter)])

    def limit(self, n):
        return FakeQuery(self._docs[:n])

    def stream(self):
        return iter(self._docs)


class FakeDocumentRef:
    def __init__(self, store, path):
        self._store = store
        self.path = path

    def get(self):
        data = self._store.get(self.path)
        doc_id = self.path.rsplit("/", 1)[-1]
        return FakeDocSnapshot(doc_id, data, self.path, self._store)

    def set(self, data):
        self._store[self.path] = dict(data)

    def update(self, data):
        current = self._store.get(self.path)
        if current is None:
            raise KeyError(f"no document at {self.path!r} to update")
        current.update(data)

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
    def parent(self):
        # Top-level collections (no "/" in path) have no parent document.
        parent_path, sep, _ = self.path.rpartition("/")
        return FakeDocumentRef(self._store, parent_path) if sep else None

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
                docs.append(FakeDocSnapshot(doc_id, data, full_path, self._store))
        return docs

    def where(self, filter):
        return FakeQuery(self._direct_children()).where(filter)

    def stream(self):
        return iter(self._direct_children())


class FakeWriteBatch:
    """Holds writes until `commit()`, as the real one does."""

    def __init__(self):
        self._writes = []

    def set(self, reference, data):
        self._writes.append((reference, data))

    def commit(self):
        for reference, data in self._writes:
            reference.set(data)


class FakeFirestore:
    """A single in-memory Firestore "database" -- a flat {path: data} store."""

    def __init__(self):
        self._store = {}

    def seed(self, path, data):
        """Test helper: place a document directly at a slash-separated path."""
        self._store[path] = dict(data)
        return self

    def collection(self, name):
        return FakeCollectionRef(self._store, name)

    def batch(self):
        return FakeWriteBatch()

    def collection_group(self, name):
        docs = []
        for full_path, data in self._store.items():
            parts = full_path.split("/")
            if len(parts) >= 2 and parts[-2] == name:
                docs.append(FakeDocSnapshot(parts[-1], data, full_path, self._store))
        return FakeQuery(docs)
