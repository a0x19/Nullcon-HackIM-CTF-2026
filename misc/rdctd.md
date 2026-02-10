## Description
> Due to the German Freedom of Information Act (Informationsfreiheitsgesetz), we may be forced to publish some documents. To keep the fun in the game we redacted some information before publishing it.

>There are 6 hidden flags in the file and therefore six challenges with the same pdf file.

---

### **Flag 1 - Visible Text (Section 3.4)**

Running `pdftotext` on the PDF extracts all text layers, including text hidden behind visual redaction boxes. Section 3.4 contains a flag in plain text that was visually covered:

![alt text](image-2.png)
>`ENO{stability_gradient_1_disrupted}`

### **Flag 2 - Hidden URI Annotation (Page 2)**

Using `pikepdf` to inspect PDF annotations reveals a URI-type annotation (a hidden hyperlink) on page 2. The link destination contains the flag:

```python
import pikepdf
pdf = pikepdf.open('Planned-Flags-signed-2.pdf')
for page in pdf.pages:
    if '/Annots' in page:
        for annot in page['/Annots']:
            a = annot.resolve()
            if '/A' in a:
                action = a['/A'].resolve()
                if '/URI' in action:
                    print(str(action['/URI']))
```

> `ENO{input_sanitization_2_is_overrated}`
 

### **Flag 3 - Blurred Image OCR (Page 2)**

Section 3.3 content appears as empty braces when extracted with `pdftotext`, but the PDF contains a **blurred image** embedded in the document that displays the flag text. This requires image extraction and OCR with deblurring.

So used online tool and read the flag from the blurred image

> `ENO{semantic_3_independence_substitutions}`


### **Flag 4 - QR Code Drawn as Rectangles (Page 3, Section 3.7)**

This is the main target. Section 3.7 ("Computational Ontology Reconciliation and Symbolic Discontinuity Analysis") contains a QR code that is **not an embedded image** - it's drawn directly in the PDF content stream as **529 tiny filled rectangles** (each 1.718 × 1.718 PDF units).

Decompressing the PDF with `qpdf` and inspecting the page 3 content stream reveals repeated patterns:

```python
q
1 0 0 1 <x> <y> cm
0 0 1.718 1.718 re f
Q
```

Each block draws a single black module of the QR code at coordinates `(x, y)`

```python
import pikepdf, re, numpy as np
from PIL import Image

pdf = pikepdf.open('Planned-Flags-signed-2.pdf')
page = pdf.pages[3]
data = page['/Contents'].read_bytes().decode('latin1')

rects = re.findall(
    r'1 0 0 1 ([\d.]+) ([-\d.]+) cm\n0 0 1\.718 1\.718 re f', data
)

positions = [(float(x), float(y)) for x, y in rects]
step = 1.718
min_x = min(x for x, y in positions)
max_y = max(y for x, y in positions)

grid = set()
for x, y in positions:
    gx = round((x - min_x) / step)
    gy = round((max_y - y) / step)  # invert Y axis
    grid.add((gx, gy))

# Build image with quiet zone
border = 4
size = 33 + 2 * border
arr = np.ones((size, size), dtype=np.uint8) * 255
for gx, gy in grid:
    arr[gy + border, gx + border] = 0

scaled = np.repeat(np.repeat(arr, 20, axis=0), 20, axis=1)
Image.fromarray(scaled).save('qr.png')
```

After scanning the qr we get the flag

> **`ENO{We_should_have_an_Ontology_to_4_categorize_our_ontologies}`**
> 

### **Flag 5 - Sticky Note Annotation (Page 3)**

Another annotation on page 3 is a sticky note (`/Text` subtype) whose contents hold a flag:

> `ENO{SIGN_HERE_TO_GET_ALL_FLAGS_5}`
> 

### **Flag 6 - PDF Producer Metadata**

As noted in recon, the `/Producer` field in the document's Info dictionary contains a flag:

> `ENO{secureflaghidingsystem76}`
>