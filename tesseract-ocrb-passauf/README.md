# tesseract-ocrb-passauf

Scripts for training a Tesseract model that reads OCR-B, so that passauf can read a
machine readable zone (MRZ) with a camera and you don't have to type it in.

This is a separate package and isn't built as part of the app or the CLI. The app only
ships the trained model, `android/app/src/main/assets/tessdata/ocrb.traineddata`.

That model is fine-tuned from `eng` in [tessdata_best](https://github.com/tesseract-ocr/tessdata_best),
which is under the Apache License 2.0, and so is distributed under it too. The app lists
it with the rest of its open-source notices.

## Existing models

There are two MRZ-trained Tesseract models in circulation, and we can't ship either of
them because of their licensing:

- `Shreeshrii/tessdata_ocrb` has **no licence at all**, so it can't be redistributed
  inside an APK. It was last touched in 2019. Its advertised 0% error rate was measured
  on synthetic samples rendered in its own training fonts.
- `DaanVanVugt/tesseract-mrz` is GPL-3.0, from 2017. Its model comes from an unnamed
  `ORCB.ttf` that went through a third-party web service, so we don't know where the
  font came from or what the service did.

Tesseract's stock English model inserts characters that aren't there, even on a
*perfectly clean* render of the standard's own specimen line:

```
truth:  L898902C36UTO7408122F1204159ZE184226B<<<<<10
eng:    LB898902C36UTO07408122F1204159ZE184226B<<<<<10
         ^                  ^
```

## The font

`fonts/ocrb10.otf`, from CTAN's `ocr-b-outline`, traced from Norbert Schwarz's METAFONT
sources. Its licence is in `fonts/OCR-B-LICENSE.txt` and is very permissive: *"you may
freely use, modify, and/or distribute any of these files, without limitation."* It has
all 37 MRZ characters.

It has to be visible to fontconfig, because `text2image` renders through Pango:

```sh
mkdir -p ~/.local/share/fonts/passauf-ocrb
cp fonts/ocrb10.otf ~/.local/share/fonts/passauf-ocrb/
fc-cache -f ~/.local/share/fonts/passauf-ocrb
```

## Running it

```sh
./train-ocrb.sh [rows] [iterations]     # writes build/ocrb.traineddata
./evaluate-ocrb.sh [rows]               # measures it against stock eng
```

Needs Tesseract with its training tools: `text2image`, `lstmtraining`,
`combine_tessdata`, `lstmeval`. Everything lands in `build/`, which is not committed and
is reproducible from these scripts.

## How the corpus is made

`generate-mrz-corpus` builds rows using passauf's `calculate_check_digit`, then
**runs every document through passauf's parser before writing it out**, so every row in
the corpus is one that the parser accepts.

The parser check is there because of the composite check digit, which is calculated over
several separate spans of the row. It's easy to get one of those spans wrong. If the
generator did, the model would be trained on rows that no real document has, and the
evaluation would use the same wrong rows and still look good.

Field lengths vary a lot on purpose. Recognisers trained on ordinary text do badly on
runs of `<`. Long names only give short runs and short names only give runs of twenty or
more, so the corpus needs both.

## Reading the results

The number to look at is `BWER`. An MRZ row has no spaces, so it counts as a single
"word", and BWER is the share of rows with *any* error in them. One wrong character is
enough for a row to fail its check digits and be discarded, so it doesn't matter how many
errors a row has.

A BWER of 20% doesn't mean that one scan in five fails. The camera keeps sending frames,
so it means that about a fifth of the frames are wasted.

## Testing with real photographs

The model is trained on synthetic renders but used on photographs, and evaluating it on
more synthetic renders can't tell you how well it does on those. The 0% error rate
advertised for `Shreeshrii/tessdata_ocrb` has the same problem.

Put real photographs in `~/.local/share/passauf/mrz-photos` (or set `PASSAUF_PHOTOS` to
another folder) as `<name>.png`, each with a `<name>.gt.txt` containing the row it shows.
`evaluate-ocrb.sh` then reports how many were read exactly. Trust that number over the
synthetic ones. Keep the photographs outside the repository, since a picture of an MRZ is
enough to unlock the document's chip.

If the model does worse on real photographs, add more realistic degradation to
`train-ocrb.sh`. More iterations won't fix it.
