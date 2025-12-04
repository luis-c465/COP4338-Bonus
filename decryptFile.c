/*
 * decryptFile() - Student Implementation Template
 *
 * Decrypt an encrypted file using XOR cipher with matrix-based key
 *
 * PARAMETERS:
 *   inputFile  - Encrypted input filename (.bin file)
 *   outputFile - Decrypted output filename (plaintext)
 *   matrix     - 2D decryption key matrix (pre-loaded, same as encryption)
 *   size       - Matrix dimension (2, 3, or 4)
 *
 * RETURNS:
 *   SUCCESS (1) on successful decryption
 *   FAILURE (0) on any error
 *
 * REQUIREMENTS:
 *   - Validate all input parameters
 *   - Process file byte-by-byte using fgetc/fputc
 *   - Apply XOR operation with matrix values
 *   - Handle errors and cleanup properly
 *
 * CRITICAL FILE MODES (⚠️ MANDATORY):
 *   Input:  fopen(inputFile, "rb") - BINARY READ MODE (REQUIRED!)
 *   Output: fopen(outputFile, "w")  - Text write mode
 *
 *   ⚠️ You MUST use "rb" mode for reading encrypted .bin files!
 *      Encrypted data is binary and must be read in binary mode.
 *      Using "r" mode may corrupt data on some systems.
 *
 * KEY INSIGHT:
 *   Since (A ⊕ B) ⊕ B = A, applying XOR twice returns original value
 *   This means encryption and decryption use the SAME operation!
 *
 */

#include "encrypt.h"

int decryptFile(const char *inputFile, const char *outputFile, int **matrix, int size)
{
    // Input validation
    if (inputFile == NULL || outputFile == NULL || matrix == NULL)
    {
        return FAILURE;
    }
    if (size < MIN_MATRIX_SIZE || size > MAX_MATRIX_SIZE)
    {
        return FAILURE;
    }

    FILE *fin = fopen(inputFile, "rb");
    if (fin == NULL)
    {
        return FAILURE;
    }

    FILE *fout = fopen(outputFile, "w");
    if (fout == NULL)
    {
        fclose(fin);
        return FAILURE;
    }

    // Setup counters & variables
    int ch;
    long byteIndex = 0;
    int elementsInMatrix = size * size;

    while ((ch = fgetc(fin)) != EOF)
    {
        // a. Determine position in encryption matrix
        int flatIndex = byteIndex % elementsInMatrix;
        int row = flatIndex / size;
        int col = flatIndex % size;

        // b. Apply description
        int decryptedVal = ch ^ matrix[row][col];

        // c. Write decrypted byte to output file
        if (fputc(decryptedVal, fout) == EOF)
        {
            fclose(fin);
            fclose(fout);
            return FAILURE;
        }

        // d. Increment byte counter
        byteIndex++;
    }

    // Cleanup
    fclose(fin);
    fclose(fout);

    return SUCCESS;
}
