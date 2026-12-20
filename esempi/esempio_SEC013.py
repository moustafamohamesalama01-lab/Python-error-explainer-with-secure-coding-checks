# Esempio insicuro: parsing XML con xml.etree.ElementTree.fromstring
# su dati non fidati (rischio di XML bomb e attacchi di espansione)
import xml.etree.ElementTree as ET

albero = ET.fromstring("<a>ciao</a>")
