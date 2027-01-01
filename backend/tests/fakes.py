"""An in-memory stand-in for the few MongoDB calls that the API uses."""
import copy
import threading


class DuplicateKeyError(Exception):
    pass


class FakeCollection:
    unique = ()

    def __init__(self, unique=()):
        self.docs, self.unique, self.lock = [], unique, threading.RLock()

    @staticmethod
    def _match(doc, query):
        return all(doc.get(k) is not None and doc[k] >= v["$gte"] if isinstance(v, dict) else doc.get(k) == v for k, v in query.items())

    def count_documents(self, query):
        return len(self.find(query))

    def find_one(self, query):
        return next(iter(self.find(query)), None)

    def find(self, query):
        with self.lock:
            return [copy.deepcopy(d) for d in self.docs if self._match(d, query)]

    def insert_one(self, doc):
        with self.lock:
            if any(d.get(k) == doc.get(k) for k in self.unique for d in self.docs):
                raise DuplicateKeyError()
            self.docs.append(copy.deepcopy(doc))

    def update_one(self, query, update):
        with self.lock:
            for d in self.docs:
                if self._match(d, query):
                    d.update(copy.deepcopy(update.get("$set", {})))
                    break

    def create_index(self, *args, **kwargs):
        return "fake-index"


class FakeDB:
    def __init__(self):
        self.projects, self.scans, self.remediation_sessions = FakeCollection(), FakeCollection(), FakeCollection()
        self.fix_pushes = FakeCollection(unique=("push_id",))
        self.fix_proposals = FakeCollection(unique=("fix_id",))
