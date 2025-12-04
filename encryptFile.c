/*
 * encryptFile() - Student Implementation Templete
 *
 * Encrypt a plaintext file using XOR cipher with matrix-based key
 *
 * PARAMETERS:
 *   inputFile  - Plaintext input filename
 *   outputFile - Encrypted output filename (.bin file)
 *   matrix     - 2D encryption key matrix (pre-loaded)
 *   size       - Matrix dimension (2, 3, or 4)
 *
 * RETURNS:
 *   SUCCESS (1) on successful encryption
 *   FAILURE (0) on any error
 *
 * REQUIREMENTS:
 *   - Validate all input parameters
 *   - Process file byte-by-byte using fgetc/fputc
 *   - Apply XOR operation with matrix values
 *   - Handle errors and cleanup properly
 *
 * CRITICAL FILE MODES (⚠️ MANDATORY):
 *   Input:  fopen(inputFile, "r")   - Text read mode
 *   Output: fopen(outputFile, "wb") - BINARY WRITE MODE (REQUIRED!)
 *
 *   ⚠️ You MUST use "wb" mode for encrypted output file!
 *      Encrypted data is binary and must be written in binary mode.
 *      Using "w" mode will corrupt the encrypted data.
 *
 */

#include "encrypt.h"

int encryptFile(const char *inputFile, const char *outputFile, int **matrix, int size)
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

    // Open both files
    FILE *fin = fopen(inputFile, "r");
    if (fin == NULL)
    {
        return FAILURE;
    }

    FILE *fout = fopen(outputFile, "wb");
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

        // b. Apply encryption
        int encryptedVal = ch ^ matrix[row][col];

        // c. Write the encrypted byte to output file
        if (fputc(encryptedVal, fout) == EOF)
        {
            fclose(fin);
            fclose(fout);
            return FAILURE;
        }

        // d. Increment byte counter
        byteIndex++;
    }

    fclose(fin);
    fclose(fout);

    return SUCCESS;
}
