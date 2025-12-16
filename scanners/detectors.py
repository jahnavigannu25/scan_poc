import re

class Detector:
    def detect(self, text):
        return []


class RegexDetector(Detector):
    def __init__(self, name, category, pattern, validator=None):
        self.name = name
        self.category = category
        self.pattern = pattern
        self.validator = validator

    def detect(self, text):
        results = []
        for match in re.findall(self.pattern, text, re.IGNORECASE):
            value = match if isinstance(match, str) else match[0]

            if self.validator and not self.validator(value):
                continue

            results.append({
                "type": self.name,
                "category": self.category,
                "value": value,
                "method": "regex"
            })
        return results


class KeywordDetector(Detector):
    def __init__(self, name, category, keywords):
        self.name = name
        self.category = category
        self.keywords = keywords

    def detect(self, text):
        lower = text.lower()
        return [
            {
                "type": self.name,
                "category": self.category,
                "value": k,
                "method": "context"
            }
            for k in self.keywords if k in lower
        ]
