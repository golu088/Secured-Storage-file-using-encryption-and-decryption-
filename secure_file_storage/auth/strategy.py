
from abc import ABC, abstractmethod

class AuthStrategy(ABC):
    @abstractmethod
    def login(self, db, username, credential):
        pass
