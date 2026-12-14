from typing import Type

from guarddog.analyzer.metadata import Detector
from guarddog.analyzer.metadata.php.typosquatting import PHPTyposquatDetector
from guarddog.analyzer.metadata.php.bundled_binary import PHPBundledBinary

PHP_METADATA_RULES = {}

classes: list[Type[Detector]] = [PHPTyposquatDetector, PHPBundledBinary]

for detectorClass in classes:
    detectorInstance = detectorClass()  # type: ignore
    PHP_METADATA_RULES[detectorInstance.get_name()] = detectorInstance
