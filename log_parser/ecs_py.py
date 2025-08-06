# Mock implementation of the ecs_py library
import collections.abc

class Base:
    def __init__(self):
        self._data = {}

    def add(self, key, value):
        keys = key.split('.')
        d = self._data
        for k in keys[:-1]:
            d = d.setdefault(k, {})
        d[keys[-1]] = value

    def to_dict(self):
        return self._data

    def __setattr__(self, name, value):
        if name == '_data':
            super().__setattr__(name, value)
        elif name == 'timestamp':
            self.add('@timestamp', value)
        else:
            self.add(name, value)
