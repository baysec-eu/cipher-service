// Test fixture only (not shipped in the app): the Zodiac Z408 plaintext
// re-enciphered homophonically, used by tests/homophonic.test.mjs as an
// accuracy check of the homophonic solver.
// Z408: the authentic Zodiac Z408 plaintext (with Zodiac's deliberate
// misspellings and the gibberish 18-char tail) re-enciphered as a faithful
// homophonic cipher (64 symbols, the documented Zodiac homophone multiplicities:
// E=7, A/S/T=6, I/O=5, N=4, F/L/R=3, D/H/W=2, others=1). The original glyph
// transcription is published only as images; this reconstruction preserves the
// plaintext and homophonic STRUCTURE so the solver can be verified against it.
export const Z408_PLAINTEXT =
  'ILIKEKILLINGPEOPLEBECAUSEITISSOMUCHFUNITISMOREFUNTHANKILLINGWILDGAMEINTHEFORRESTBECAUSEMANISTHEMOSTDANGEROUEANAMALOFALLTOKILLSOMETHINGGIVESMETHEMOSTTHRILLINGEXPERENCEITISEVENBETTERTHANGETTINGYOURROCKSOFFWITHAGIRLTHEBESTPARTOFITISTHAEWHENIDIEIWILLBEREBORNINPARADICEANDALLTHEIHAVEKILLEDWILLBECOMEMYSLAVESIWILLNOTGIVEYOUMYNAMEBECAUSEYOUWILLTRYTOSLOIDOWNORSTOPMYCOLLECTINGOFSLAVESFORMYAFTERLIFEEBEORIETEMETHHPITI';
export const Z408_CIPHERTEXT =
  'zRA2b2CSSCK34bE4Rc5d6i7nfztzppF876ZN7LBvCr8HTfO7LwZjJ2DRSDK31zRX3k8aBKwYaPIUTcsy5c6l7sd8lMBoyYf8IouWhM3fUE7ghKj8jRGNkQRvH2CRSpH8awYzK33A9bq8cwZe8IrxyYVARRCL3e!4gVgM6aCtznc9cK5euwfUxYmL3fxtAL3@E7VTF62nGON1BtYm3CUSuZa5bpw4hUwINCyzptZic0ZdMAXAeC1DRS5eVf5ETKzK4kVlWA6glLWmQQuZaBYi9c2BSScW1DQR5d6E8f8@rQj9gsz0zQSJGv3B9g@H78@Jj8b5b6l7sc@I71CQQvT@xEoRECXF1KGTpxH48@6ESQd6yDM3FPqRm9fqPGU8@hOtfTQzOab5bHUAcvd8fwZY4CxD';

